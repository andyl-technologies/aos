import Hub.Oci.Preserve

/-!
# The OCI registry: what is never deleted, and who wins a race

The user-facing consequences of `Hub.Oci.Inv`.

## Nothing reachable is deleted

A digest is `Reachable` when a root names it (a tag, a release root, a
retained history entry, a lease, an upload or publication in flight), or a
catalogued manifest that is itself reachable names it. `reachable_present`
is the headline: in every state the registry can reach, by any interleaving
of every party's steps, a reachable catalogued digest is `active` and its
object is on every placement the catalog records. `delete_spares_kept` says
the same thing about the one step that removes objects: a delete request,
whenever it arrives, leaves the object of every row that is not `deleting`
exactly as it was.

A push that succeeded is covered by the same theorems. `pushed_present` says
the row a successful `catalog` inserts is active and present; and
`active_survives` says no single step removes an active row or moves it to
`deleting`. An active row can only be tombstoned by an apply, and
`reachable_blocks_apply` says an apply is refused while one of its
candidates is reachable. A pull is not a step: it writes nothing.
`Hub.Oci.Actions` gives the identity check it makes on the bytes it serves.

## Writers and collectors

`Event.writer` marks the catalog-affecting steps and `Event.quiet` the steps
that neither compare nor advance the state row. Every step of a pusher or
tagger is one or the other.

* `writer_checks_and_bumps`: a writer commits only with the lock and fence
  free, and advances the epoch.
* `writer_defeats_apply`, `apply_defeats_writer`: of a writer and an apply
  that are both ready in one state, whichever commits first causes the other
  to be refused. They compare and write the same row.
* `tombstone_blocks_writers`: while any row is tombstoned or deleting, every
  writer is refused. In particular no push adopts a digest a run is deleting.
* `quiet_keeps_applicable`: a quiet step cannot make an applicable plan
  inapplicable. This is the proof obligation for skipping the epoch.

## Grace

* `rooted_grace_fresh`: a rooted row carries no stamp.
* `drop_restarts_grace`: removing a row's last root stamps it with the
  remover's reading, in the same step.
* `apply_waits_for_grace`: an apply that is not retiring tombstones only rows
  stamped at least the grace period before the applier's reading.

## Theorems

* `protected_active`, `reachable_active`, `reachable_child_catalogued`:
  protected and reachable rows are active, and reachability stays inside the
  catalog.
* `kept_present`, `reachable_present`, `delete_spares_kept`: kept objects
  are present and delete requests leave them alone.
* `pushed_present`, `active_survives`: a successful push is present and no
  step removes an active row.
* `rooted_blocks_apply`, `referenced_blocks_apply`, `reachable_blocks_apply`:
  an apply with a rooted, referenced, or reachable candidate is refused.
* `lock_has_live_run`, `one_applying_run`: the lock always names an applying
  run, and there is at most one.
* `guard_apply_iff`: what the guard of `apply` means.
* `writer_checks_and_bumps`, `writer_defeats_apply`, `apply_defeats_writer`,
  `tombstone_blocks_writers`, `quiet_keeps_applicable`: the two writer
  classes.
* `rooted_grace_fresh`, `drop_restarts_grace`, `apply_waits_for_grace`:
  grace.
* `lifecycleIs_iff`, `finalize_accounts`: every candidate of a finalized run
  is recorded removed or restored, and every unconfirmed action of a removed
  candidate is recorded leaked.
-/

namespace Hub.Oci

variable {s : State}

/-! ## Reachability -/

/-- A digest that a root names, or that a reachable catalogued manifest
names. -/
inductive Reachable (s : State) : Nat → Prop where
  /-- A root names the digest. -/
  | root {d : Nat} : rooted s.roots d = true → Reachable s d
  /-- A reachable catalogued manifest names the digest. -/
  | edge {m c : Nat} {parent : Blob} :
    Reachable s m → s.blobs m = some parent → c ∈ parent.children → Reachable s c

/-- A digest that a root names, or that an active manifest names: what the
apply-time check of a candidate looks for. -/
def Protected (s : State) (d : Nat) : Prop :=
  rooted s.roots d = true ∨
    ∃ m parent, s.blobs m = some parent ∧ parent.lifecycle = .active ∧ d ∈ parent.children

/-- A protected row is active: it is neither tombstoned nor being deleted. -/
theorem protected_active (inv : Inv s) {d : Nat} {row : Blob} (hb : s.blobs d = some row)
    (kept : Protected s d) : row.lifecycle = .active := by
  by_cases live : row.lifecycle = .active
  · exact live
  · rcases kept with isRooted | ⟨m, parent, hm, active, hc⟩
    · obtain ⟨root, hr, eq⟩ := rooted_iff.mp isRooted
      exact absurd eq (inv.tomb.tomb_unrooted d row hb live root hr)
    · exact absurd active (inv.tomb.tomb_parents d row m parent hb live hm hc)

/-- A reachable row is active. -/
theorem reachable_active (inv : Inv s) {d : Nat} (reach : Reachable s d) :
    ∀ row, s.blobs d = some row → row.lifecycle = .active := by
  induction reach with
  | root isRooted => exact fun row hb => protected_active inv hb (.inl isRooted)
  | edge _ hm hc ih =>
    exact fun row hb => protected_active inv hb (.inr ⟨_, _, hm, ih _ hm, hc⟩)

/-- Every digest a reachable catalogued manifest names is catalogued and
active: reachability never leaves the catalog through an edge. -/
theorem reachable_child_catalogued (inv : Inv s) {m c : Nat} {parent : Blob}
    (reach : Reachable s m) (hm : s.blobs m = some parent) (hc : c ∈ parent.children) :
    ∃ child, s.blobs c = some child ∧ child.lifecycle = .active := by
  have live := reachable_active inv reach parent hm
  obtain ⟨child, hchild, _⟩ := inv.tomb.closed m parent c hm (by rw [live]; decide) hc
  exact ⟨child, hchild, reachable_active inv (.edge reach hm hc) child hchild⟩

/-! ## Presence -/

/-- A row that is not `deleting` has its object on every placement the
catalog records. -/
theorem kept_present (inv : Inv s) {d p : Nat} {row : Blob} (hb : s.blobs d = some row)
    (alive : row.lifecycle ≠ .deleting) (hp : p ∈ row.placed) :
    (s.store p d).isSome = true := by
  obtain ⟨w, had, _⟩ := inv.store.kept d row p hb alive hp
  simp [had]

/-- **Nothing reachable is deleted.** In every state the registry reaches,
whatever pushers, taggers, planners, appliers, deletion workers, the
provider, and registry deletion did and in whatever order, a catalogued
digest reachable from a tag, a release root, a history entry, a lease, an
upload or publication in flight, or through manifests from one of those, is
active and its object is on every placement the catalog records. -/
theorem reachable_present (run : Star Step State.initial s) {d : Nat} {row : Blob}
    (reach : Reachable s d) (hb : s.blobs d = some row) :
    row.lifecycle = .active ∧ ∀ p ∈ row.placed, (s.store p d).isSome = true := by
  have inv := Inv.reachable run
  have live := reachable_active inv reach row hb
  exact ⟨live, fun p hp => kept_present inv hb (by rw [live]; decide) hp⟩

/-- A delete request, whenever it arrives, leaves the object of every row
that is not `deleting` exactly as it was. -/
theorem delete_spares_kept (inv : Inv s) {p d v p' d' : Nat} {row : Blob}
    (ok : Allowed s (.providerDelete p d v)) (hb : s.blobs d' = some row)
    (alive : row.lifecycle ≠ .deleting) (hp : p' ∈ row.placed) :
    (apply s (.providerDelete p d v)).store p' d' = s.store p' d' := by
  have recorded : (⟨p, d, v⟩ : Intent) ∈ s.intents := by simpa [Allowed, guard] using ok
  obtain ⟨w, had, above⟩ := inv.store.kept d' row p' hb alive hp
  rw [had]
  exact delete_keeps had above recorded

/-- **A push that succeeds is present and catalogued.** The row a successful
`catalog` inserts is active, records the placements the pusher named, and has
its object on each of them. -/
theorem pushed_present (inv : Inv s) {d : Nat} {children placed : List Nat} {size now : Nat}
    (ok : Allowed s (.catalog d children placed size now)) :
    ∃ row, (apply s (.catalog d children placed size now)).blobs d = some row ∧
      row.lifecycle = .active ∧ row.placed = placed ∧ row.children = children ∧
      ∀ p ∈ placed, ((apply s (.catalog d children placed size now)).store p d).isSome = true := by
  have after := inv.catalog ok
  have hb : (apply s (.catalog d children placed size now)).blobs d =
      some { children, placed, size, lifecycle := .active,
             since := if rooted s.roots d then none else some now } := by
    simp [apply, Map.set]
  exact ⟨_, hb, rfl, rfl, rfl, fun p hp => kept_present after hb (by simp) hp⟩

/-- No single step removes an active row, changes its edges or placements,
or moves it to `deleting`. The only thing that can happen to it is an apply
that tombstones it. -/
theorem active_survives (inv : Inv s) {t : State} (step : Step s t) {d : Nat} {row : Blob}
    (hb : s.blobs d = some row) (live : row.lifecycle = .active) :
    ∃ after, t.blobs d = some after ∧ after.children = row.children ∧
      after.placed = row.placed ∧ after.lifecycle ≠ .deleting := by
  have same : ∀ {t : State}, t.blobs = s.blobs →
      ∃ after, t.blobs d = some after ∧ after.children = row.children ∧
        after.placed = row.placed ∧ after.lifecycle ≠ .deleting :=
    fun eq => ⟨row, by rw [eq]; exact hb, rfl, rfl, by rw [live]; decide⟩
  obtain ⟨e, ok, rfl⟩ := step
  cases e with
  | claim d' => exact same rfl
  | put d' p =>
    simp only [Allowed, guard, Option.isSome_iff_exists] at ok
    obtain ⟨wrote, hc⟩ := ok
    rw [apply_put hc]
    exact same rfl
  | latePut d' p => exact same rfl
  | catalog d' children placed size now =>
    obtain ⟨_, wrote, hc, _, _⟩ := guard_catalog ok
    have ne : d ≠ d' := by
      intro eq
      rw [eq, inv.store.claim_fresh d' wrote hc] at hb
      cases hb
    exact ⟨row, by simpa [apply, Map.set, ne] using hb, rfl, rfl, by rw [live]; decide⟩
  | releaseClaim d' => exact same rfl
  | addRoot kind source d' =>
    refine ⟨clearStamp d' d row, ?_, ?_, ?_, ?_⟩
    · show (s.blobs d).map (clearStamp d' d) = _
      rw [hb]
      rfl
    all_goals unfold clearStamp; split <;> simp [live]
  | dropRoot kind source d' now =>
    refine ⟨stampAt d' now
      (rooted (s.roots.filter fun root => root != ⟨kind, source, d'⟩) d') d row, ?_, ?_, ?_, ?_⟩
    · show (s.blobs d).map (stampAt d' now _ d) = _
      rw [hb]
      rfl
    all_goals unfold stampAt; split <;> simp [live, Blob.stamp]
  | setGrace seconds => exact same rfl
  | setRoute enabled => exact same rfl
  | plan r captured candidates targets retire expires => exact same rfl
  | planBlocked r => exact same rfl
  | apply r now =>
    obtain ⟨_, _, run, hr, _⟩ := guard_apply ok
    rw [apply_apply hr]
    refine ⟨tombstoneIn run.candidates now d row, ?_, ?_, ?_, ?_⟩
    · show (s.blobs d).map (tombstoneIn run.candidates now d) = _
      rw [hb]
      rfl
    all_goals unfold tombstoneIn; split <;> simp [live, Blob.stamp]
  | abort r =>
    simp only [apply]
    split <;> exact same rfl
  | expire r now =>
    simp only [apply]
    split <;> exact same rfl
  | dispatch r i =>
    obtain ⟨_, run, a, target, ha, _, htarget, dead, _⟩ := guard_dispatch ok
    rw [apply_dispatch ha]
    have ne : d ≠ a.digest := by
      intro eq
      rw [eq, htarget] at hb
      cases hb
      exact dead live
    refine ⟨row, ?_, rfl, rfl, by rw [live]; decide⟩
    show (s.blobs d).map (markDeleting a.digest d) = _
    rw [hb]
    simp [markDeleting, ne]
  | providerDelete p d' v => exact same rfl
  | confirm r i =>
    simp only [apply]
    split <;> exact same rfl
  | giveUp r i =>
    simp only [apply]
    split <;> exact same rfl
  | finalize r =>
    simp only [apply]
    split
    · exact ⟨_, settle_keeps hb (by rw [live]; decide), rfl, rfl, by simp⟩
    · exact same rfl
  | repair p d' v => exact same rfl
  | fenceTake op => exact same rfl
  | fenceRelease op => exact same rfl

/-! ## The lock -/

/-- The lock is never held with no live run: it names a run that is
applying. -/
theorem lock_has_live_run (inv : Inv s) {r : Nat} (held : s.lock = some r) :
    ∃ run, s.runs r = some run ∧ run.phase = .applying :=
  inv.lock.locked r held

/-- At most one run is applying. -/
theorem one_applying_run (inv : Inv s) {r r' : Nat} {run run' : Run} (hr : s.runs r = some run)
    (hr' : s.runs r' = some run') (applying : run.phase = .applying)
    (applying' : run'.phase = .applying) : r = r' := by
  have one := inv.lock.applying r run hr applying
  have two := inv.lock.applying r' run' hr' applying'
  exact Option.some.inj (one.symm.trans two)

/-! ## Apply and the two writer classes -/

/-- What the guard of `apply` means. -/
theorem guard_apply_iff {r now : Nat} :
    guard s (.apply r now) = true ↔
      s.lock = none ∧ s.fence = none ∧ ∃ run, s.runs r = some run ∧ run.phase = .planned ∧
        run.captured = s.epoch ∧ now < run.expires ∧
        (run.retire = true → s.routeEnabled = false) ∧
        ∀ c ∈ run.candidates, collectable s run now c = true := by
  constructor
  · exact guard_apply
  · rintro ⟨free, unfenced, run, hr, planned, captured, open_, route, candidates⟩
    have off : (run.retire && s.routeEnabled) = false := by
      cases retiring : run.retire with
      | false => rfl
      | true => simp [route retiring]
    simp [guard, State.unlocked, free, unfenced, hr, planned, captured, open_, off]
    exact candidates

/-- An apply that is not retiring is refused while a root names one of its
candidates. -/
theorem rooted_blocks_apply {r now c : Nat} {run : Run} (hr : s.runs r = some run)
    (candidate : c ∈ run.candidates) (retiring : run.retire = false)
    (isRooted : rooted s.roots c = true) : ¬ Allowed s (.apply r now) := by
  intro ok
  obtain ⟨_, _, run', hr', _, _, _, _, candidates⟩ := guard_apply ok
  rw [hr] at hr'
  cases hr'
  obtain ⟨_, _, _, noRoot, _⟩ := collectable_iff.mp (candidates c candidate)
  obtain ⟨root, hroot, eq⟩ := rooted_iff.mp isRooted
  have allowed := List.all_eq_true.mp noRoot root hroot
  simp [eq, retiring] at allowed

/-- An apply is refused while a catalogued manifest outside the run names
one of its candidates. -/
theorem referenced_blocks_apply (inv : Inv s) {r now c m : Nat} {run : Run} {parent : Blob}
    (hr : s.runs r = some run) (candidate : c ∈ run.candidates) (hm : s.blobs m = some parent)
    (hc : c ∈ parent.children) (outside : m ∉ run.candidates) : ¬ Allowed s (.apply r now) := by
  intro ok
  obtain ⟨_, _, run', hr', _, _, _, _, candidates⟩ := guard_apply ok
  rw [hr] at hr'
  cases hr'
  obtain ⟨_, _, _, _, named, _⟩ := collectable_iff.mp (candidates c candidate)
  have inRun : run.candidates.contains m = true :=
    parentsAll_test named (inv.tomb.known m parent hm) hm hc
  exact outside (List.contains_iff_mem.mp inRun)

/-- **A run cannot take what is reachable.** An apply that is not retiring is
refused while any of its candidates is reachable. So a blob that a pull can
reach through a tag is not tombstoned by a run planned earlier: the tag, or
the manifest that names the blob, makes the run fail its check, however old
the plan and whatever its epoch. -/
theorem reachable_blocks_apply (inv : Inv s) {r now : Nat} {run : Run}
    (hr : s.runs r = some run) (retiring : run.retire = false) {c : Nat}
    (reach : Reachable s c) : c ∈ run.candidates → ¬ Allowed s (.apply r now) := by
  induction reach with
  | root isRooted => exact fun candidate => rooted_blocks_apply hr candidate retiring isRooted
  | @edge m c parent _ hm hc ih =>
    intro candidate
    by_cases inRun : m ∈ run.candidates
    · exact ih inRun
    · exact referenced_blocks_apply inv hr candidate hm hc inRun

/-- Whether a step is a catalog-affecting writer: it can make a collection
plan wrong, so it compares the lock and fence and advances the epoch. -/
def Event.writer : Event → Bool
  | .claim _ | .catalog _ _ _ _ _ | .addRoot _ _ _ | .setGrace _ | .setRoute _ => true
  | _ => false

/-- Whether a step is a quiet writer or a provider effect: it neither
compares nor advances the state row. -/
def Event.quiet : Event → Bool
  | .put _ _ | .latePut _ _ | .releaseClaim _ | .dropRoot _ _ _ _ | .providerDelete _ _ _ => true
  | _ => false

/-- A catalog-affecting writer commits only with the lock and the fence
free, advances the epoch by one, and leaves the runs alone. -/
theorem writer_checks_and_bumps {e : Event} (isWriter : e.writer = true) (ok : Allowed s e) :
    s.lock = none ∧ s.fence = none ∧ (apply s e).epoch = s.epoch + 1 ∧
      (apply s e).runs = s.runs := by
  cases e <;> try (simp [Event.writer] at isWriter; done)
  all_goals
    simp only [Allowed, guard, Bool.and_eq_true, State.unlocked_iff] at ok
  · exact ⟨ok.1.1.1, ok.1.1.2, rfl, rfl⟩
  · exact ⟨ok.1.1, ok.1.2, rfl, rfl⟩
  · exact ⟨ok.1.1, ok.1.2, rfl, rfl⟩
  · exact ⟨ok.1, ok.2, rfl, rfl⟩
  · exact ⟨ok.1, ok.2, rfl, rfl⟩

/-- A writer and an apply ready in one state: if the writer commits first,
the apply is refused. Its plan was computed at an epoch that is no longer
current. -/
theorem writer_defeats_apply {e : Event} {r now : Nat} (isWriter : e.writer = true)
    (ok : Allowed s e) (ready : Allowed s (.apply r now)) :
    ¬ Allowed (apply s e) (.apply r now) := by
  obtain ⟨_, _, bumped, sameRuns⟩ := writer_checks_and_bumps isWriter ok
  obtain ⟨_, _, run, hr, _, captured, _⟩ := guard_apply ready
  intro after
  obtain ⟨_, _, run', hr', _, captured', _⟩ := guard_apply after
  rw [sameRuns, hr] at hr'
  cases hr'
  rw [bumped] at captured'
  omega

/-- A writer and an apply ready in one state: if the apply commits first, the
writer is refused. The run holds the lock on the row the writer compares. -/
theorem apply_defeats_writer {e : Event} {r now : Nat} (isWriter : e.writer = true)
    (ready : Allowed s (.apply r now)) : ¬ Allowed (apply s (.apply r now)) e := by
  obtain ⟨_, _, run, hr, _⟩ := guard_apply ready
  intro after
  have free := (writer_checks_and_bumps isWriter after).1
  rw [apply_apply hr] at free
  cases free

/-- While any row is tombstoned or deleting, every catalog-affecting writer
is refused. No push takes a claim on, adds a root to, or links to a digest a
run is deleting; it waits for the run to finish. -/
theorem tombstone_blocks_writers (inv : Inv s) {d : Nat} {row : Blob}
    (hb : s.blobs d = some row) (dead : row.lifecycle ≠ .active) {e : Event}
    (isWriter : e.writer = true) : ¬ Allowed s e :=
  fun ok => inv.tomb.tomb_locked d row hb dead (writer_checks_and_bumps isWriter ok).1

/-- **A quiet step cannot invalidate a plan.** If an apply is allowed, it is
still allowed after any quiet step: an object write, a claim release, a
delete request landing, or the removal of a root. This is what permits those
steps to skip the comparison and the epoch. -/
theorem quiet_keeps_applicable {e : Event} {r now : Nat} (isQuiet : e.quiet = true)
    (ok : Allowed s e) (ready : Allowed s (.apply r now)) :
    Allowed (apply s e) (.apply r now) := by
  cases e <;> try (simp [Event.quiet] at isQuiet; done)
  · simp only [Allowed, guard, Option.isSome_iff_exists] at ok
    obtain ⟨wrote, hc⟩ := ok
    rw [apply_put hc]
    exact ready
  · exact ready
  · exact ready
  · next kind source d at_ =>
    obtain ⟨free, unfenced, run, hr, planned, captured, open_, route, candidates⟩ :=
      guard_apply ready
    let after := s.roots.filter fun root => root != ⟨kind, source, d⟩
    refine guard_apply_iff.mpr ⟨free, unfenced, run, hr, planned, captured, open_, route, ?_⟩
    intro c hcand
    obtain ⟨row, hb, live, noRoot, named, grace, cover⟩ :=
      collectable_iff.mp (candidates c hcand)
    refine collectable_iff.mpr ⟨stampAt d at_ (rooted after d) c row, ?_, ?_, ?_, ?_, ?_, ?_⟩
    · show (s.blobs c).map (stampAt d at_ (rooted after d) c) = _
      rw [hb]
      rfl
    · unfold stampAt
      split <;> simp [live, Blob.stamp]
    · refine List.all_eq_true.mpr fun root hroot => ?_
      exact List.all_eq_true.mp noRoot root (List.mem_filter.mp hroot).1
    · refine List.all_eq_true.mpr fun m hm => ?_
      have old := List.all_eq_true.mp named m hm
      show (match (s.blobs m).map (stampAt d at_ (rooted after d) m) with
        | some parent => !parent.children.contains c || run.candidates.contains m
        | none => true) = true
      cases hsm : s.blobs m with
      | none => rfl
      | some parent =>
        simp only [hsm] at old
        have same : (stampAt d at_ (rooted after d) m parent).children = parent.children := by
          unfold stampAt; split <;> rfl
        simp only [Option.map_some, same]
        exact old
    · show graceOk s run now _ = true
      unfold graceOk at grace ⊢
      cases hsince : row.since with
      | none =>
        simp only [hsince, Bool.or_false] at grace
        simp [grace]
      | some stamped =>
        have same : (stampAt d at_ (rooted after d) c row).since = some stamped := by
          unfold stampAt
          split <;> simp [Blob.stamp, hsince]
        rw [same]
        simpa [hsince] using grace
    · unfold covered at cover ⊢
      have same : (stampAt d at_ (rooted after d) c row).placed = row.placed := by
        unfold stampAt; split <;> rfl
      rw [same]
      exact cover
  · exact ready

/-! ## Grace -/

/-- A rooted row carries no unreferenced stamp. Whenever its last root is
later removed, its grace starts then, not at some earlier time. -/
theorem rooted_grace_fresh (inv : Inv s) {d : Nat} {row : Blob} (hb : s.blobs d = some row)
    (isRooted : rooted s.roots d = true) : row.since = none :=
  inv.grace.rooted_unstamped d row hb isRooted

/-- Removing a row's last root stamps it unreferenced at the remover's
reading, in the same step. -/
theorem drop_restarts_grace (inv : Inv s) {kind : RootKind} {source d now : Nat} {row : Blob}
    (hb : s.blobs d = some row) (isRooted : rooted s.roots d = true)
    (last : rooted (s.roots.filter fun root => root != ⟨kind, source, d⟩) d = false) :
    (apply s (.dropRoot kind source d now)).blobs d = some { row with since := some now } := by
  have none := inv.grace.rooted_unstamped d row hb isRooted
  show (s.blobs d).map (stampAt d now _ d) = _
  rw [hb]
  simp [stampAt, last, Blob.stamp, none]

/-- An apply that is not retiring tombstones only rows that were stamped
unreferenced at least the grace period before the applier's reading. -/
theorem apply_waits_for_grace {r now c : Nat} {run : Run} (hr : s.runs r = some run)
    (ok : Allowed s (.apply r now)) (retiring : run.retire = false)
    (candidate : c ∈ run.candidates) :
    ∃ row stamped, s.blobs c = some row ∧ row.since = some stamped ∧
      stamped + s.grace ≤ now := by
  obtain ⟨_, _, run', hr', _, _, _, _, candidates⟩ := guard_apply ok
  rw [hr] at hr'
  cases hr'
  obtain ⟨row, hb, _, _, _, grace, _⟩ := collectable_iff.mp (candidates c candidate)
  unfold graceOk at grace
  cases hsince : row.since with
  | none => simp [hsince, retiring] at grace
  | some stamped => exact ⟨row, stamped, hb, hsince, by simpa [hsince, retiring] using grace⟩

/-! ## What finalize records -/

/-- What the lifecycle test means. -/
theorem lifecycleIs_iff {d : Nat} {lifecycle : Lifecycle} :
    s.lifecycleIs d lifecycle = true ↔
      ∃ row, s.blobs d = some row ∧ row.lifecycle = lifecycle := by
  unfold State.lifecycleIs
  cases s.blobs d <;> simp

/-- Finalization accounts for every candidate. A candidate recorded
`removed` has no row afterwards; a candidate recorded `restored` is active
afterwards; and every action of a removed candidate either was confirmed or
is recorded `leaked` with its placement. Nothing is removed silently. -/
theorem finalize_accounts (run : Run) :
    (∀ d ∈ (run.finalized s).removed, settle s.blobs d = none) ∧
    (∀ d ∈ (run.finalized s).restored,
      ∃ row, settle s.blobs d = some row ∧ row.lifecycle = .active) ∧
    ∀ a ∈ run.actions, a.digest ∈ (run.finalized s).removed →
      a.phase = .confirmed ∨ (a.digest, a.placement) ∈ (run.finalized s).leaked := by
  refine ⟨?_, ?_, ?_⟩
  · intro d hd
    obtain ⟨row, hb, gone⟩ := lifecycleIs_iff.mp (List.mem_filter.mp hd).2
    simp [settle, hb, gone]
  · intro d hd
    obtain ⟨row, hb, tomb⟩ := lifecycleIs_iff.mp (List.mem_filter.mp hd).2
    exact ⟨_, settle_keeps hb (by rw [tomb]; decide), rfl⟩
  · intro a ha removed
    have gone := (List.mem_filter.mp removed).2
    by_cases confirmed : a.phase = .confirmed
    · exact .inl confirmed
    · refine .inr (List.mem_map.mpr ⟨a, List.mem_filter.mpr ⟨ha, ?_⟩, rfl⟩)
      simp [confirmed, gone]

end Hub.Oci
