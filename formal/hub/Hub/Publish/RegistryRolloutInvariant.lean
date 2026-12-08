import Hub.Publish.RegistryRollout
import Hub.Publish.RegistryRestoreInvariant
import Hub.Publish.RolloutInvariant

/-!
# Row formats of a registry across a rolling deploy: what always holds

The consequences of the rules of `Hub.Publish.RegistryRollout`, for every
kind of row at once.

## The invariant

`Inv` says: the registry invariant holds; every format in use, of every kind,
is accepted by every registered release; a registry row's format is in use;
and every unfinished publication is listed, with its own format and its
manifest session's format in use.

A row is *live* (`Live`) if a replica may still have to act on it: a registry
row always, a publication row and its session while the publication is
`preparing`, writing pointers, or `failed`.

## What follows

* **A replica acts on a row only if its release reads it**
  (`unknown_format_refused`), and a refused step changes nothing
  (`refusal_changes_nothing`).
* **Formats are never rewritten in place by an ordinary step.** A row's
  format changes only in a migration of a registry row, or when a
  transaction creates the publication the row belongs to
  (`format_never_rewritten`).
* **Every live row is readable by every registered replica**
  (`live_row_readable`), **and a release cannot register while a live row it
  cannot read exists** (`join_reads_every_live_row`).
* **The rollout never blocks a step the registry allows.** A registered
  replica may take any transaction whose rows are live
  (`registered_can_act`, `registered_can_create`): whatever mix of releases
  is registered, each unfinished publication, each stage, each import, and
  each authority change can be carried on by any of them.
* **A new format can be introduced under the window rule.** While adjacent
  releases share a format of a kind, the registered releases always share
  one (`can_write_under_window`); a registry row can be migrated to any
  format they share (`can_migrate`), and the format it had can then be
  retired (`superseded_format_can_retire`).
* **Per kind, the rollout is a run of `Hub.Lifecycle.Versions`**
  (`roll_step`, `roll_reaches`).
* `zombie_replica_lowers_channel_floor`: counterexample. A replica that keeps
  acting after its registration was removed, and does not look at the
  channel row's format, reads the row under an older encoding that has no
  floor and moves the channel back.

## Theorems

* `mem_count`, `mem_use`: what `count` and `use` contain.
* `unfinished_after`, `created_fresh`: a transaction makes unfinished only
  the publication it creates, and creates only a publication that had no
  row.
* `Inv.initial`, `Inv.step`, `Inv.reach`: the invariant holds initially, is
  preserved, and so holds in every reachable state.
* `use_reaches`, `registered_reaches`: the steps of `Hub.Lifecycle.Versions`
  that match the first use of a format and the registrations.
* `live_row_in_use`: a live row's format is in use.
* `Inv.create`: the case of `Inv.step` for a transaction that creates a
  publication.
* `keyed_cases`: a kind with a row per publication is the publication or its
  session.
* `roll_step`, `roll_reaches`, `can_write_under_window`: the rollout of each
  kind.
* `unknown_format_refused`, `refusal_changes_nothing`,
  `format_never_rewritten`: who may act on a row, and what changes a format.
* `live_row_readable`, `join_reads_every_live_row`, `registered_can_act`,
  `registered_can_create`, `can_migrate`, `superseded_format_can_retire`:
  the rollout blocks nothing the registry allows.
* `zombie_replica_lowers_channel_floor`: the counterexample.
-/

namespace Hub.Publish.RegistryRollout

open Hub.Lifecycle.Versions (Releases)
open Hub.Publish.RegistryRestore (Timing created pubPart_cases)

variable {rel : Kind → Releases} {tm : Timing}

/-! ## Helpers -/

/-- A format is counted once it is added or if it was counted before. -/
theorem mem_count {v w : Nat} {l : List Nat} : v ∈ count w l ↔ v = w ∨ v ∈ l := by
  unfold count
  split <;> grind

/-- The formats in use after one more of a kind. -/
theorem mem_use {inuse : Kind → List Nat} {kind k : Kind} {v w : Nat} :
    v ∈ use inuse kind w k ↔ (k = kind ∧ v = w) ∨ v ∈ inuse k := by
  unfold use
  split <;> simp_all [mem_count]

/-- A transaction makes unfinished only the publication it creates. -/
theorem unfinished_after {r : Registry.State} {e : Registry.Event} (inv : Registry.Inv r)
    (allowed : Registry.Allowed tm.registry r e) {id : Nat}
    (after : Rollout.unfinished (Registry.apply tm.registry r e).pub id) :
    Rollout.unfinished r.pub id ∨ created e = some id := by
  have after' : Rollout.unfinished
      (run (Publication.apply tm.registry.publication) r.pub (Registry.pubPart r e)) id := after
  have ok := allowed.2.1
  rcases pubPart_cases r e with none | ⟨pe, one, creates⟩
  · rw [none] at after'
    exact .inl after'
  · rw [one] at after' ok
    simp only [run] at after'
    simp only [accepted, Bool.and_true, decide_eq_true_eq] at ok
    cases pe with
    | create j parent required now =>
      rcases Rollout.unfinished_create after' with rfl | old
      · exact .inr (creates _ _ _ _ rfl)
      · exact .inl old
    | _ => exact .inl (Rollout.unfinished_step inv.pub ok rfl after')

/-- A transaction creates only a publication that had no row. -/
theorem created_fresh {r : Registry.State} {e : Registry.Event}
    (allowed : Registry.Allowed tm.registry r e) {id : Nat} (made : created e = some id) :
    r.pub.phase id = none := by
  have ok := allowed.2.1
  cases e with
  | publication pe =>
    cases pe with
    | create j parent required now =>
      simp only [created, Option.some.injEq] at made
      subst made
      simp only [Registry.pubPart, accepted, Bool.and_true, decide_eq_true_eq,
        Publication.Allowed] at ok
      exact ok.1
    | _ => simp [created] at made
  | stageEdit j required now =>
    simp only [created, Option.some.injEq] at made
    subst made
    simp only [Registry.pubPart, accepted, Bool.and_true, decide_eq_true_eq,
      Publication.Allowed] at ok
    exact ok.1
  | _ => simp [created] at made

/-- A kind with a row per publication is the publication or its session. -/
theorem keyed_cases {kind : Kind} (keyed : kind.keyed = true) :
    kind = .publication ∨ kind = .manifest := by
  cases kind <;> simp_all [Kind.keyed]

/-! ## The invariant -/

/-- What holds in every reachable state. -/
structure Inv (rel : Kind → Releases) (s : State) : Prop where
  /-- The registry invariant. -/
  base : Registry.Inv s.reg
  /-- Every format in use is accepted by every registered release. -/
  understood : ∀ kind, ∀ v ∈ s.inuse kind, ∀ m ∈ s.registered, v ∈ (rel kind).accepts m
  /-- A registry row's format is in use. -/
  single : ∀ kind, kind.keyed = false → s.format kind 0 ∈ s.inuse kind
  /-- Every unfinished publication is listed. -/
  listed : ∀ id, Rollout.unfinished s.reg.pub id → id ∈ s.opened
  /-- The format of an unfinished publication's row and session is in use. -/
  keyed : ∀ id kind, kind.keyed = true → Rollout.unfinished s.reg.pub id →
    s.format kind id ∈ s.inuse kind

/-- A new registry whose first writer is one of its placements satisfies the
invariant. -/
theorem Inv.initial {placements : List Nat} {writer : Authority.Writer}
    (placed : writer.placement ∈ placements) : Inv rel (State.initial placements writer) where
  base := Registry.Inv.initial placed
  understood := fun _ _ _ m h => by simp [State.initial] at h
  single := fun kind h => by simp [State.initial, h]
  listed := fun id h => by
    simp [Rollout.unfinished, State.initial, Registry.State.initial,
      Publication.State.initial] at h
  keyed := fun id kind _ h => by
    simp [Rollout.unfinished, State.initial, Registry.State.initial,
      Publication.State.initial] at h

/-- A transaction that creates a publication preserves the invariant. -/
theorem Inv.create {s : State} (inv : Inv rel s) {release pv mv : Nat} {e : Registry.Event}
    (allowed : Allowed rel tm s (.create release e pv mv)) :
    Inv rel (apply tm s (.create release e pv mv)) := by
  obtain ⟨_, made, common, _, base⟩ := allowed
  cases h : created e with
  | none => simp [h] at made
  | some id =>
    obtain ⟨b, understood, single, listed, keyed⟩ := inv
    have fresh := fun j => unfinished_after (tm := tm) (id := j) b base
    simp only [apply, h]
    refine ⟨b.step ⟨e, base, rfl⟩, ?_, ?_, ?_, ?_⟩
    · intro kind v member m registered
      rcases mem_use.mp member with ⟨rfl, rfl⟩ | member
      · exact (common m registered).2
      · rcases mem_use.mp member with ⟨rfl, rfl⟩ | member
        · exact (common m registered).1
        · exact understood kind v member m registered
    · intro kind plain
      have old := single kind plain
      have notPub : kind ≠ .publication := by rintro rfl; simp [Kind.keyed] at plain
      have notMan : kind ≠ .manifest := by rintro rfl; simp [Kind.keyed] at plain
      simp only [notPub, notMan, false_and, ite_false]
      exact mem_use.mpr (.inr (mem_use.mpr (.inr old)))
    · intro j open_
      rcases fresh j open_ with old | new
      · exact List.mem_cons_of_mem _ (listed j old)
      · rw [h] at new
        cases new
        exact List.mem_cons_self
    · intro j kind isKeyed open_
      by_cases same : j = id
      · subst same
        rcases keyed_cases isKeyed with rfl | rfl
        · simp only [true_and, ite_true]
          exact mem_use.mpr (.inr (mem_use.mpr (.inl ⟨rfl, rfl⟩)))
        · simp only [reduceCtorEq, false_and, ite_false, true_and, ite_true]
          exact mem_use.mpr (.inl ⟨rfl, rfl⟩)
      · have old : Rollout.unfinished s.reg.pub j := by
          rcases fresh j open_ with old | new
          · exact old
          · rw [h] at new
            cases new
            exact absurd rfl same
        simp only [same, and_false, ite_false]
        exact mem_use.mpr (.inr (mem_use.mpr (.inr (keyed j kind isKeyed old))))

/-- Every step preserves the invariant. -/
theorem Inv.step {s t : State} (inv : Inv rel s) (step : Step rel tm s t) : Inv rel t := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | join n =>
    refine ⟨inv.base, ?_, inv.single, inv.listed, inv.keyed⟩
    intro kind v member m registered
    rcases List.mem_cons.mp registered with rfl | registered
    · exact allowed.2 kind (Kind.mem_all kind) v member
    · exact inv.understood kind v member m registered
  | leave n =>
    exact ⟨inv.base,
      fun kind v member m registered =>
        inv.understood kind v member m (List.mem_of_mem_erase registered),
      inv.single, inv.listed, inv.keyed⟩
  | create release e pv mv => exact inv.create allowed
  | act release b =>
    obtain ⟨plain, _, _, base⟩ := allowed
    cases b with
    | reg e =>
      have fresh := fun j => unfinished_after (tm := tm) (id := j) inv.base base
      have old : ∀ id, Rollout.unfinished (Registry.apply tm.registry s.reg e).pub id →
          Rollout.unfinished s.reg.pub id := by
        intro id open_
        rcases fresh id open_ with old | new
        · exact old
        · have none : created e = none := plain
          rw [none] at new
          cases new
      exact ⟨inv.base.step ⟨e, base, rfl⟩, inv.understood, inv.single,
        fun id open_ => inv.listed id (old id open_),
        fun id kind isKeyed open_ => inv.keyed id kind isKeyed (old id open_)⟩
    | mirror e => exact ⟨inv.base, inv.understood, inv.single, inv.listed, inv.keyed⟩
  | migrate release kind version =>
    obtain ⟨_, plain, common, _⟩ := allowed
    refine ⟨inv.base, ?_, ?_, inv.listed, ?_⟩
    · intro k v member m registered
      rcases mem_use.mp member with ⟨rfl, rfl⟩ | member
      · exact common m registered
      · exact inv.understood k v member m registered
    · intro k isPlain
      simp only [apply]
      by_cases same : k = kind
      · subst same
        simp only [true_and, ite_true]
        exact mem_use.mpr (.inl ⟨rfl, rfl⟩)
      · simp only [same, false_and, ite_false]
        exact mem_use.mpr (.inr (inv.single k isPlain))
    · intro id k isKeyed open_
      have other : k ≠ kind := by rintro rfl; rw [plain] at isKeyed; cases isKeyed
      simp only [apply, other, false_and, ite_false]
      exact mem_use.mpr (.inr (inv.keyed id k isKeyed open_))
  | retireFormat kind version =>
    obtain ⟨_, free⟩ := allowed
    unfold unused at free
    refine ⟨inv.base, ?_, ?_, inv.listed, ?_⟩
    · intro k v member m registered
      simp only [apply] at member
      split at member
      · exact inv.understood k v (List.mem_of_mem_erase member) m registered
      · exact inv.understood k v member m registered
    · intro k isPlain
      simp only [apply]
      split
      · rename_i same
        subst same
        rw [isPlain] at free
        exact (List.mem_erase_of_ne (by simpa using free)).mpr (inv.single k isPlain)
      · exact inv.single k isPlain
    · intro id k isKeyed open_
      simp only [apply]
      split
      · rename_i same
        subst same
        rw [isKeyed] at free
        exact (List.mem_erase_of_ne (free id (inv.listed id open_) open_)).mpr
          (inv.keyed id k isKeyed open_)
      · exact inv.keyed id k isKeyed open_

/-- The invariant holds in every state reachable from one where it holds. -/
theorem Inv.reach {s t : State} (run : Star (Step rel tm) s t) (inv : Inv rel s) : Inv rel t := by
  induction run with
  | refl => exact inv
  | tail _ step ih => exact ih.step step

/-! ## The rollout of each kind -/

/-- Counting a format every registered release accepts is no step of
`Hub.Lifecycle.Versions` if it was counted, and its `issue` otherwise. -/
theorem use_reaches (registered : List Nat) (inuse : Kind → List Nat) (kind k : Kind) (v : Nat)
    (common : ∀ m ∈ registered, v ∈ (rel kind).accepts m) (some_ : registered ≠ []) :
    Star (Hub.Lifecycle.Versions.Step (rel k)) ⟨registered, inuse k, []⟩
      ⟨registered, use inuse kind v k, []⟩ := by
  unfold use
  split
  · rename_i same
    subst same
    unfold count
    split
    · exact .refl _
    · exact .single ⟨.issue v, ⟨some_, common⟩, rfl⟩
  · exact .refl _

/-- Per kind, every step is no step or steps of the rollout machine of
`Hub.Lifecycle.Versions`: `join`, `leave`, `issue` for the first use of a
format, and `expire` for its retirement. -/
theorem roll_step {s t : State} (step : Step rel tm s t) (kind : Kind) :
    Star (Hub.Lifecycle.Versions.Step (rel kind)) (roll s kind) (roll t kind) := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | join n =>
    exact .single ⟨.join n, ⟨allowed.1, allowed.2 kind (Kind.mem_all kind)⟩, rfl⟩
  | leave n => exact .single ⟨.leave n, allowed, rfl⟩
  | create release e pv mv =>
    obtain ⟨registered, made, common, _, _⟩ := allowed
    have some_ : s.registered ≠ [] := fun empty => by rw [empty] at registered; cases registered
    cases h : created e with
    | none => simp [h] at made
    | some id =>
      simp only [apply, h]
      exact (use_reaches s.registered s.inuse .publication kind pv
          (fun m r => (common m r).1) some_).trans
        (use_reaches s.registered (use s.inuse .publication pv) .manifest kind mv
          (fun m r => (common m r).2) some_)
  | act release b => cases b <;> exact .refl _
  | migrate release k version =>
    obtain ⟨registered, _, common, _⟩ := allowed
    have some_ : s.registered ≠ [] := fun empty => by rw [empty] at registered; cases registered
    exact use_reaches s.registered s.inuse k kind version common some_
  | retireFormat k version =>
    simp only [roll, apply]
    split
    · rename_i same
      subst same
      exact .single ⟨.expire version, allowed.1, rfl⟩
    · exact .refl _

/-- Per kind, every run projects to a run of the rollout machine. -/
theorem roll_reaches {s t : State} (run : Star (Step rel tm) s t) (kind : Kind) :
    Star (Hub.Lifecycle.Versions.Step (rel kind)) (roll s kind) (roll t kind) := by
  induction run with
  | refl => exact .refl _
  | tail _ step ih => exact ih.trans (roll_step step kind)

/-- The registrations alone are a run of the rollout machine of any kind,
from its initial state. -/
theorem registered_reaches {placements : List Nat} {writer : Authority.Writer} {s : State}
    (run : Star (Step rel tm) (State.initial placements writer) s) (kind : Kind) :
    Star (Hub.Lifecycle.Versions.Step (rel kind)) Hub.Lifecycle.Versions.State.initial
      ⟨s.registered, [], []⟩ := by
  induction run with
  | refl => exact .refl _
  | tail _ step ih =>
    obtain ⟨e, allowed, rfl⟩ := step
    cases e with
    | join n => exact ih.tail ⟨.join n, ⟨allowed.1, fun _ h => by cases h⟩, rfl⟩
    | leave n => exact ih.tail ⟨.leave n, allowed, rfl⟩
    | create release e pv mv =>
      simp only [apply]
      split <;> exact ih
    | act release b => cases b <;> exact ih
    | migrate release k version => exact ih
    | retireFormat k version => exact ih

/-- While every release shares a format of a kind with the next one, the
registered releases always share one: at no instant of a rollout is there no
format in which a row of the kind can be written. -/
theorem can_write_under_window {kind : Kind} (window : (rel kind).Window)
    {placements : List Nat} {writer : Authority.Writer} {s : State}
    (run : Star (Step rel tm) (State.initial placements writer) s) (some_ : s.registered ≠ []) :
    ∃ version, ∀ m ∈ s.registered, version ∈ (rel kind).accepts m := by
  obtain ⟨v, _, common⟩ :=
    Hub.Lifecycle.Versions.never_empty window (registered_reaches run kind) some_
  exact ⟨v, common⟩

/-! ## Who may act on a row -/

/-- A replica whose release does not accept the format of a row a
transaction touches is refused the transaction, with or without the creation
of a publication. -/
theorem unknown_format_refused {s : State} {release : Nat} {b : Base} {row : Kind × Nat}
    (touches : row ∈ touched s b)
    (unread : s.format row.1 row.2 ∉ (rel row.1).accepts release) :
    ¬ Allowed rel tm s (.act release b) ∧
      ∀ e pv mv, b = .reg e → ¬ Allowed rel tm s (.create release e pv mv) := by
  refine ⟨fun allowed => unread (allowed.2.2.1 row touches), ?_⟩
  rintro e pv mv rfl allowed
  exact unread (allowed.2.2.2.1 row touches)

/-- A refused step changes nothing. -/
theorem refusal_changes_nothing {s : State} {e : Event} (refused : ¬ Allowed rel tm s e) :
    (trace rel tm s [e]).2 = s := by
  have : check rel tm s e ≠ .ok () := fun h => refused (check_iff.mp h)
  simp only [trace, traceWith]
  split
  · next ok => exact absurd ok this
  · rfl

/-- A row's format changes only in a migration of a registry row, or when a
transaction creates the publication the row belongs to, which had no row
before. No other step rewrites, upgrades, or downgrades a format. -/
theorem format_never_rewritten {s : State} {e : Event} (allowed : Allowed rel tm s e)
    {kind : Kind} {key : Nat} (changed : (apply tm s e).format kind key ≠ s.format kind key) :
    (∃ release version, e = .migrate release kind version ∧ kind.keyed = false ∧ key = 0) ∨
      ∃ release x pv mv, e = .create release x pv mv ∧ created x = some key ∧
        kind.keyed = true ∧ s.reg.pub.phase key = none := by
  cases e with
  | join n => exact absurd rfl changed
  | leave n => exact absurd rfl changed
  | act release b => cases b <;> exact absurd rfl changed
  | retireFormat k version => exact absurd rfl changed
  | migrate release k version =>
    simp only [apply] at changed
    split at changed
    · rename_i same
      obtain ⟨rfl, rfl⟩ := same
      exact .inl ⟨release, version, rfl, allowed.2.1, rfl⟩
    · exact absurd rfl changed
  | create release x pv mv =>
    right
    obtain ⟨_, made, _, _, base⟩ := allowed
    cases h : created x with
    | none => simp [h] at made
    | some id =>
      simp only [apply, h] at changed
      have fresh := created_fresh (tm := tm) base h
      split at changed
      · rename_i same
        obtain ⟨rfl, rfl⟩ := same
        exact ⟨release, x, pv, mv, rfl, h, rfl, fresh⟩
      · split at changed
        · rename_i same
          obtain ⟨rfl, rfl⟩ := same
          exact ⟨release, x, pv, mv, rfl, h, rfl, fresh⟩
        · exact absurd rfl changed

/-- Whether a replica may still have to act on a row: a registry row always,
a publication's row and session while the publication is unfinished. -/
def Live (s : State) (row : Kind × Nat) : Prop :=
  if row.1.keyed = true then Rollout.unfinished s.reg.pub row.2 else row.2 = 0

/-- A live row's format is counted as in use. -/
theorem live_row_in_use {s : State} (inv : Inv rel s) {row : Kind × Nat} (live : Live s row) :
    s.format row.1 row.2 ∈ s.inuse row.1 := by
  unfold Live at live
  split at live
  · rename_i isKeyed
    exact inv.keyed row.2 row.1 isKeyed live
  · rename_i plain
    rw [live]
    exact inv.single row.1 (by simpa using plain)

/-- Every live row's format is accepted by every registered release:
whichever replica looks at it can read it. -/
theorem live_row_readable {s : State} (inv : Inv rel s) {row : Kind × Nat} (live : Live s row)
    {release : Nat} (registered : release ∈ s.registered) :
    s.format row.1 row.2 ∈ (rel row.1).accepts release :=
  inv.understood row.1 _ (live_row_in_use inv live) release registered

/-- A release registers only if it reads every live row: a replica cannot
join while an unfinished publication, a session, or a registry row has a
format it does not accept. -/
theorem join_reads_every_live_row {s : State} (inv : Inv rel s) {n : Nat}
    (allowed : Allowed rel tm s (.join n)) {row : Kind × Nat} (live : Live s row) :
    s.format row.1 row.2 ∈ (rel row.1).accepts n :=
  allowed.2 row.1 (Kind.mem_all row.1) _ (live_row_in_use inv live)

/-- The rollout never blocks a step the registry allows: a registered
replica may take any transaction or step whose rows are live. -/
theorem registered_can_act {s : State} (inv : Inv rel s) {release : Nat}
    (registered : release ∈ s.registered) {b : Base} (plain : creates b = none)
    (live : ∀ row ∈ touched s b, Live s row) (base : baseAllowed tm s b) :
    Allowed rel tm s (.act release b) :=
  ⟨plain, .inl registered, fun row touches => live_row_readable inv (live row touches) registered,
    base⟩

/-- A registered replica may take any transaction that creates a
publication, under any formats every registered release accepts. -/
theorem registered_can_create {s : State} (inv : Inv rel s) {release : Nat}
    (registered : release ∈ s.registered) {e : Registry.Event} {id pv mv : Nat}
    (made : created e = some id)
    (common : ∀ m ∈ s.registered,
      pv ∈ (rel .publication).accepts m ∧ mv ∈ (rel .manifest).accepts m)
    (live : ∀ row ∈ touched s (.reg e), Live s row)
    (base : Registry.Allowed tm.registry s.reg e) :
    Allowed rel tm s (.create release e pv mv) :=
  ⟨registered, by simp [made], common,
    fun row touches => live_row_readable inv (live row touches) registered, base⟩

/-- A registered replica may migrate a registry row to any format every
registered release accepts. -/
theorem can_migrate {s : State} (inv : Inv rel s) {release : Nat}
    (registered : release ∈ s.registered) {kind : Kind} (plain : kind.keyed = false)
    {version : Nat} (common : ∀ m ∈ s.registered, version ∈ (rel kind).accepts m) :
    Allowed rel tm s (.migrate release kind version) :=
  ⟨registered, plain, common, inv.understood kind _ (inv.single kind plain) release registered⟩

/-- After a migration, the format the row had can be retired, which lets a
release that does not read it register. -/
theorem superseded_format_can_retire {s : State} (inv : Inv rel s) {release : Nat} {kind : Kind}
    {version : Nat} (allowed : Allowed rel tm s (.migrate release kind version))
    (differs : s.format kind 0 ≠ version) :
    Allowed rel tm (apply tm s (.migrate release kind version))
      (.retireFormat kind (s.format kind 0)) := by
  obtain ⟨_, plain, _, _⟩ := allowed
  refine ⟨mem_use.mpr (.inr (inv.single kind plain)), ?_⟩
  unfold unused
  rw [plain]
  simp only [apply, Bool.false_eq_true, ite_false, and_self, ite_true]
  exact fun eq => differs eq.symm

/-! ## A replica that ignores registration and the format -/

/-- Two releases. Both read format 0 of every row; only release 2 reads
format 2. -/
def twoReleases : Kind → Releases :=
  fun _ => { accepts := fun release => if release = 2 then [0, 2] else [0] }

/-- The guard when a replica may advance the channel without being
registered and without looking at the channel row's format. Format 0 of the
channel row has no floor, so such a replica checks none. -/
def AllowedZombie (rel : Kind → Releases) (tm : Timing) (s : State) (e : Event) : Prop :=
  Allowed rel tm s e ∨
    match e with
    | .act _ (.reg (.advance expected target)) =>
      s.reg.channel.version = expected ∧ target ∈ s.reg.channel.attested
    | _ => False

/-- The weakened guard is decided by evaluating it. -/
instance (rel : Kind → Releases) (tm : Timing) (s : State) (e : Event) :
    Decidable (AllowedZombie rel tm s e) := by
  unfold AllowedZombie; split <;> infer_instance

/-- One step when such a replica exists. -/
def StepZombie (rel : Kind → Releases) (tm : Timing) (s t : State) : Prop :=
  ∃ e, AllowedZombie rel tm s e ∧ t = apply tm s e

/-- Replicas of releases 1 and 2 register. An index is installed and attests
releases 3 and 5. The replica of release 1 is removed. The channel row is
migrated to format 2 and advanced to release 5. -/
def zombieBefore : List Event :=
  [ .join 1, .join 2,
    .act 2 (.reg (.index (.install 0 ⟨0, 7, 0, true, true⟩))),
    .act 2 (.reg (.attest 3)), .act 2 (.reg (.attest 5)),
    .leave 1, .migrate 2 .channel 2, .act 2 (.reg (.advance 0 5)) ]

/-- The removed replica of release 1 advances the channel to release 3. -/
def zombieAfter : List Event :=
  [ .act 1 (.reg (.advance 1 3)) ]

/-- A replica that keeps acting after its registration was removed, and does
not look at the channel row's format, moves a channel from release 5 back to
release 3. With the rules, the same step is refused, both because the
replica is not registered and because its release does not accept the row's
format (`unknown_format_refused`). -/
theorem zombie_replica_lowers_channel_floor :
    ∃ s t, Star (StepZombie twoReleases .standard) (State.initial [1] ⟨1, 0, 0⟩) s ∧
      Star (StepZombie twoReleases .standard) s t ∧
      s.reg.channel.floor = 5 ∧ s.format .channel 0 = 2 ∧
      2 ∉ (twoReleases .channel).accepts 1 ∧
      t.reg.channel.frontier = some 3 ∧ t.reg.channel.floor = 3 ∧
      ¬ Allowed twoReleases .standard s (.act 1 (.reg (.advance 1 3))) :=
  ⟨run (apply .standard) (State.initial [1] ⟨1, 0, 0⟩) zombieBefore,
    run (apply .standard) (run (apply .standard) (State.initial [1] ⟨1, 0, 0⟩) zombieBefore)
      zombieAfter,
    star_run (allowed := AllowedZombie twoReleases .standard) (by decide),
    star_run (allowed := AllowedZombie twoReleases .standard) (by decide),
    by decide, by decide, by decide, by decide, by decide, by decide⟩

end Hub.Publish.RegistryRollout
