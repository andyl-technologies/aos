import Hub.Publish.Rollout

/-!
# Registry publication across a rollout: what always holds

The invariant of `Hub.Publish.Rollout` and what follows from it. The
invariant joins three things: the publication invariant of
`Hub.Publish.Publication`, the rollout invariant of
`Hub.Lifecycle.Versions`, and the link between them, which is that the
format of every unfinished publication is counted as in use. Since a release
joins only if it accepts every format in use, every registered replica can
read every unfinished publication, whichever release created it.

The last section drops the format check and shows a replica that reads a row
under an older encoding committing a publication with a required placement
missing.

## Theorems

* `unfinished_step`, `unfinished_create`: only `create` makes a publication
  unfinished, and only the one it creates.
* `auto_subject_unfinished`: a recovery step names only an unfinished
  publication.
* `Inv.initial`, `Inv.step`, `Inv.reach`: the invariant holds in every
  reachable state.
* `roll_reaches`: the registered releases and formats in use evolve by steps
  of the rollout machine of `Hub.Lifecycle.Versions`.
* `unknown_format_refused`: a replica whose release does not accept a
  publication's format is refused every step that names the publication,
  commit and recovery included.
* `refusal_changes_nothing`: a refused step leaves every row as it was.
* `format_never_rewritten`: no step changes the format of an existing
  publication.
* `unfinished_readable`: every unfinished publication's format is accepted by
  every registered release.
* `lift_auto`: a run of the Hub's own recovery steps can be taken by any
  registered replica.
* `can_finish`: while any replica is registered, every publication that is
  not the head can be retired.
* `can_create_under_window`: while adjacent releases share a format, some
  format is accepted by every registered release.
* `blind_replica_commits_short`: counterexample; a replica that ignores the
  format and reads a row under an older encoding commits a publication with
  a required placement missing.
-/

namespace Hub.Publish.Rollout

open Hub.Lifecycle.Versions (Releases)
open Hub.Publish.Publication (Timing Phase)

variable {rel : Releases} {tm : Timing}

/-! ## The invariant -/

/-- What holds in every reachable state. -/
structure Inv (rel : Releases) (s : State) : Prop where
  /-- The publication invariant. -/
  base : Publication.Inv s.pubs
  /-- Every unfinished publication is listed. -/
  listed : ∀ id, unfinished s.pubs id → id ∈ s.opened
  /-- The format of every unfinished publication is counted as in use. -/
  in_use : ∀ id, unfinished s.pubs id → s.format id ∈ s.roll.inflight
  /-- The rollout invariant of `Hub.Lifecycle.Versions`. -/
  roll : Hub.Lifecycle.Versions.Inv rel s.roll

/-- A registry with no publication and no replica satisfies the invariant. -/
theorem Inv.initial (rel : Releases) (placements : List Nat) : Inv rel (State.initial placements) :=
  { base := Publication.Inv.initial placements
    listed := fun id h => by simp [unfinished, State.initial, Publication.State.initial] at h
    in_use := fun id h => by simp [unfinished, State.initial, Publication.State.initial] at h
    roll := Hub.Lifecycle.Versions.Inv.initial rel }

/-- A publication step other than `create` makes no publication unfinished
that was not. -/
theorem unfinished_step {pubs : Publication.State} {e : Publication.Event}
    (inv : Publication.Inv pubs) (allowed : Publication.Allowed pubs e)
    (notCreate : isCreate e = false) {id : Nat}
    (after : unfinished (Publication.apply tm pubs e) id) : unfinished pubs id := by
  have headReady := inv.head_ready
  cases e with
  | create => simp [isCreate] at notCreate
  | _ =>
    simp only [Publication.Allowed, Publication.holds, Publication.overdue] at allowed <;>
      simp only [unfinished, Publication.apply, Publication.failed, Publication.setPhase]
        at after ⊢ <;>
      (try split at after) <;> grind

/-- Creating a publication makes only that publication unfinished. -/
theorem unfinished_create {pubs : Publication.State} {id j : Nat} {parent : Option Nat}
    {required : List Nat} {now : Nat}
    (after : unfinished (Publication.apply tm pubs (.create id parent required now)) j) :
    j = id ∨ unfinished pubs j := by
  simp only [unfinished, Publication.apply, Publication.setPhase] at after ⊢
  grind

/-- Every step preserves the invariant. -/
theorem Inv.step {s t : State} (inv : Inv rel s) (step : Step rel tm s t) : Inv rel t := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | join n =>
    exact ⟨inv.base, inv.listed, inv.in_use, inv.roll.step ⟨.join n, allowed, rfl⟩⟩
  | leave n =>
    exact ⟨inv.base, inv.listed, inv.in_use, inv.roll.step ⟨.leave n, allowed, rfl⟩⟩
  | create release id parent required now version =>
    obtain ⟨registered, common, base⟩ := allowed
    refine ⟨inv.base.step ⟨_, base, rfl⟩, ?_, ?_, ?_⟩
    · intro j h
      rcases unfinished_create h with rfl | old
      · exact List.mem_cons_self
      · exact List.mem_cons_of_mem _ (inv.listed j old)
    · intro j h
      simp only [apply]
      by_cases same : j = id
      · subst same
        simp only [↓reduceIte]
        split
        · assumption
        · exact List.mem_cons_self
      · rcases unfinished_create h with eq | old
        · exact absurd eq same
        · simp only [same, ↓reduceIte]
          split
          · exact inv.in_use j old
          · exact List.mem_cons_of_mem _ (inv.in_use j old)
    · simp only [apply]
      split
      · exact inv.roll
      · exact inv.roll.step
          ⟨.issue version, ⟨fun empty => (by rw [empty] at registered; cases registered), common⟩, rfl⟩
  | act release e =>
    obtain ⟨notCreate, _, _, base⟩ := allowed
    exact ⟨inv.base.step ⟨_, base, rfl⟩,
      fun id h => inv.listed id (unfinished_step inv.base base notCreate h),
      fun id h => inv.in_use id (unfinished_step inv.base base notCreate h), inv.roll⟩
  | retireFormat version =>
    obtain ⟨counted, free⟩ := allowed
    refine ⟨inv.base, inv.listed, ?_, inv.roll.step ⟨.expire version, counted, rfl⟩⟩
    intro id h
    exact (List.mem_erase_of_ne (free id (inv.listed id h) h)).mpr (inv.in_use id h)

/-- The invariant holds in every state reachable from one that satisfies
it. -/
theorem Inv.reach {s t : State} (run : Star (Step rel tm) s t) (inv : Inv rel s) : Inv rel t :=
  Star.invariant (inv := Inv rel)
    (fun _ _ (i : Inv rel _) (st : Step rel tm _ _) => i.step st) run inv

/-- The registered releases and the formats in use evolve by steps of the
rollout machine of `Hub.Lifecycle.Versions`, so every theorem about its
reachable states holds of them. -/
theorem roll_reaches {s t : State} (run : Star (Step rel tm) s t) :
    Star (Hub.Lifecycle.Versions.Step rel) s.roll t.roll := by
  induction run with
  | refl => exact .refl _
  | tail _ step ih =>
    obtain ⟨e, allowed, rfl⟩ := step
    cases e with
    | join n => exact ih.tail ⟨.join n, allowed, rfl⟩
    | leave n => exact ih.tail ⟨.leave n, allowed, rfl⟩
    | create release id parent required now version =>
      obtain ⟨registered, common, _⟩ := allowed
      simp only [apply]
      split
      · exact ih
      · exact ih.tail
          ⟨.issue version, ⟨fun empty => (by rw [empty] at registered; cases registered), common⟩, rfl⟩
    | act release e => exact ih
    | retireFormat version => exact ih.tail ⟨.expire version, allowed.1, rfl⟩

/-! ## A replica that does not know the format -/

/-- A replica whose release does not accept a publication's format version is
refused every step that names the publication: it can neither commit it, nor
fail it, nor recover it. -/
theorem unknown_format_refused {s : State} {release id : Nat}
    (unknown : s.format id ∉ rel.accepts release) {e : Publication.Event}
    (names : subject e = some id) : ¬ Allowed rel s (.act release e) := by
  rintro ⟨_, _, read, _⟩
  simp only [readable, names] at read
  exact unknown read

/-- A refused step leaves every row, every format, and the rollout exactly as
they were. -/
theorem refusal_changes_nothing {s : State} {e : Event} (refused : ¬ Allowed rel s e) :
    (trace rel tm s [e]).2 = s := by
  have : check rel s e ≠ .ok () := fun h => refused (check_iff.mp h)
  simp only [trace, traceWith]
  split
  · next ok => exact absurd ok this
  · rfl

/-- No step changes the format version of an existing publication: a replica
never downgrades or rewrites a row's format. -/
theorem format_never_rewritten {s : State} {e : Event} (allowed : Allowed rel s e) {id : Nat}
    (exists_ : s.pubs.phase id ≠ none) : (apply tm s e).format id = s.format id := by
  cases e with
  | create release j parent required now version =>
    have fresh : s.pubs.phase j = none := allowed.2.2.1
    have distinct : id ≠ j := fun eq => exists_ (eq ▸ fresh)
    simp [apply, distinct]
  | _ => rfl

/-- Every unfinished publication's format is accepted by every registered
release: whichever replica looks at it can read it. -/
theorem unfinished_readable {s : State} (inv : Inv rel s) {id : Nat}
    (open_ : unfinished s.pubs id) {release : Nat} (registered : release ∈ s.roll.registered) :
    s.format id ∈ rel.accepts release :=
  inv.roll.inflight _ (inv.in_use id open_) release registered

/-! ## A rollout strands no publication -/

/-- A recovery step names only an unfinished publication. -/
theorem auto_subject_unfinished {pubs : Publication.State} {e : Publication.Event}
    (auto : Publication.Auto e) (allowed : Publication.Allowed pubs e) {id : Nat}
    (names : subject e = some id) : unfinished pubs id := by
  cases e <;> simp only [Publication.Auto] at auto <;>
    simp only [Publication.Allowed, Publication.overdue] at allowed <;>
    simp only [subject, Option.some.injEq, reduceCtorEq] at names <;>
    simp only [unfinished] <;> grind

/-- A run of the Hub's own recovery steps can be taken by any registered
replica, with the rollout left as it is. -/
theorem lift_auto {s : State} (inv : Inv rel s) {release : Nat}
    (registered : release ∈ s.roll.registered) {target : Publication.State}
    (run : Star (Publication.AutoStep tm) s.pubs target) :
    ∃ t, Star (Step rel tm) s t ∧ t.pubs = target ∧ t.roll = s.roll := by
  induction run with
  | refl => exact ⟨s, .refl s, rfl, rfl⟩
  | tail _ step ih =>
    obtain ⟨t, runT, pubsT, rollT⟩ := ih
    obtain ⟨e, auto, allowed, rfl⟩ := step
    have invT : Inv rel t := Inv.reach runT inv
    have notCreate : isCreate e = false := by cases e <;> simp_all [Publication.Auto, isCreate]
    have read : readable rel t release e := by
      unfold readable
      split
      · next id names =>
        exact unfinished_readable invT
          (auto_subject_unfinished auto (pubsT ▸ allowed) names) (rollT ▸ registered)
      · trivial
    exact ⟨apply tm t (.act release e),
      runT.tail ⟨.act release e, ⟨notCreate, .inl (rollT ▸ registered), read, pubsT ▸ allowed⟩, rfl⟩,
      by simp [apply, pubsT], rollT⟩

/-- While any replica is registered, every publication that is not the head
can be retired, whichever release created it and whichever releases are
registered now: a rollout strands no publication. -/
theorem can_finish {s : State} (inv : Inv rel s) {release : Nat}
    (registered : release ∈ s.roll.registered) {id : Nat} {phase : Phase}
    (exists_ : s.pubs.phase id = some phase) (notHead : phase ≠ .ready) :
    CanReach (Step rel tm) (fun t => t.pubs.phase id = some .retired) s := by
  obtain ⟨target, run, retired⟩ := Publication.can_retire (tm := tm) exists_ notHead
  obtain ⟨t, runT, pubsT, _⟩ := lift_auto inv registered run
  exact ⟨t, runT, by show t.pubs.phase id = some .retired; rw [pubsT]; exact retired⟩

/-- While every release shares a format with the next one, the registered
releases always share one: at no instant of a rollout is there no format in
which the next publication can be written. -/
theorem can_create_under_window (window : rel.Window) {placements : List Nat} {s : State}
    (reach : Star (Step rel tm) (State.initial placements) s) (some_ : s.roll.registered ≠ []) :
    ∃ version, ∀ m ∈ s.roll.registered, version ∈ rel.accepts m := by
  obtain ⟨v, _, common⟩ := Hub.Lifecycle.Versions.never_empty window (roll_reaches reach) some_
  exact ⟨v, common⟩

/-! ## A replica that ignores the format -/

/-- What a replica of the older release sees of a row written under the newer
format. The newer format lists several required placements; the older reader
has room for one and drops the rest. -/
def misread (pub : Publication.Pub) : Publication.Pub :=
  { pub with required := pub.required.take 1 }

/-- The guard of a replica that ignores the format version: its commit checks
the required placements it sees. -/
def AllowedBlind (s : Publication.State) : Publication.Event → Prop
  | .commit id token =>
    Publication.holds s id token ∧ (s.pubs id).parent = s.head ∧
      ∀ p ∈ (misread (s.pubs id)).required, (s.wm p).mutable = some id
  | e => Publication.Allowed s e

/-- The weakened guard is decided by evaluating it. -/
instance (s : Publication.State) (e : Publication.Event) : Decidable (AllowedBlind s e) := by
  cases e <;> unfold AllowedBlind <;> infer_instance

/-- One step when the committing replica ignores the format version. -/
def StepBlind (tm : Timing) (s t : Publication.State) : Prop :=
  ∃ e, AllowedBlind s e ∧ t = Publication.apply tm s e

/-- A publication requires placements 1 and 2. Its pointers are installed on
placement 1 only, and a replica of the older release commits it. -/
def blindSchedule : List Publication.Event :=
  [ .create 1 none [1, 2] 0, .openPointers 1 0, .beginAdvance 1 1 1, .dispatch 1 1 1, .land 1,
    .settle 1, .finalize 1 1 1, .commit 1 1 ]

/-- A replica that ignores the format version and reads the row under the
older encoding commits a publication with a required placement missing:
publication 1 is the head, placement 2 is required, and placement 2 never
received its pointers. -/
theorem blind_replica_commits_short :
    ∃ s, Star (StepBlind .standard) (Publication.State.initial [1, 2]) s ∧
      s.head = some 1 ∧ 2 ∈ (s.pubs 1).required ∧ s.pointer 2 = none ∧
      ¬ Publication.servable s 2 :=
  ⟨run (Publication.apply .standard) (Publication.State.initial [1, 2]) blindSchedule,
    star_run (allowed := AllowedBlind) (by decide), by decide, by decide, by decide, by decide⟩

end Hub.Publish.Rollout
