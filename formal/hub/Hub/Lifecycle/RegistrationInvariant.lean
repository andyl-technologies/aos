import Hub.Lifecycle.Registration

/-!
# Registration expiry: what holds in every reachable state

`Hub.Lifecycle.Registration` defines heartbeats, eviction, lapse, the
transaction deadline, and the rule for raising the floor. This module proves
that the floor never passes a replica that may still begin work or still has
a transaction within its deadline, for every interleaving of those steps,
every crash, every lost acknowledgement, and every pair of clock readings
within the skew bound.

The invariant ties each replica's local facts to the registry:

* a replica that has a granted time either has a row that outlives the
  granted time by all but the skew, or the registry's clock is already so far
  on that no reading within the bound lets the replica begin work;
* a replica with an open transaction either has a row, or its row lapsed no
  earlier than the skew before the transaction began, and then either the
  floor has not passed the replica or the registry's clock is so far on that
  the transaction is past its deadline on every reading within the bound.

## Theorems

* `mark_replica`, `mark_generation`, `mark_expires`: eviction changes only
  the `evicted` flag.
* `Inv.initial`, `Inv.step`, `Inv.reach`: the invariant holds in every
  reachable state.
* `begin_supported`: a replica that may begin work has a registration row and
  a binary at or above the floor.
* `unregistered_cannot_begin`: a replica with no registration row cannot
  begin work on any reading within the bound.
* `lapsed_replica_stopped`: once a replica's rows have lapsed it cannot begin
  work; it stopped by its own clock before the registry removed the row.
* `timely_supported`: a transaction within its deadline belongs to a binary
  at or above the floor.
* `commit_iff_timely`: in every reachable state the commit guard and the
  deadline agree; the guard never refuses a transaction that is within its
  deadline, so no abort is forced by a contracting step.
* `commits_supported`: every commit compared a floor its binary met.
* `raise_excludes_only_stopped`: when the floor is raised, a replica below
  the new floor cannot begin work and has no transaction within its deadline.
* `row_can_lapse`: every registration row can be removed; no registration is
  held for ever.
* `floor_can_rise`: once no row is below the new floor, the floor can be
  raised after the wait.
* `eviction_by_delete_lets_floor_pass`: if eviction deletes the row, the
  floor passes a replica that may still begin work.
* `no_wait_forces_abort`: if the floor is raised without the wait, a
  transaction within its deadline belongs to a binary below the floor, and
  only the commit guard stops it.
-/

namespace Hub.Lifecycle.Registration

/-! ## Eviction keeps the row -/

/-- Eviction does not change whose row it is. -/
theorem mark_replica (r : Nat) (row : Row) : (mark r row).replica = row.replica := by
  unfold mark
  split <;> rfl

/-- Eviction does not change the generation a row names. -/
theorem mark_generation (r : Nat) (row : Row) : (mark r row).generation = row.generation := by
  unfold mark
  split <;> rfl

/-- Eviction does not change when a row lapses. -/
theorem mark_expires (r : Nat) (row : Row) : (mark r row).expires = row.expires := by
  unfold mark
  split <;> rfl

/-! ## The invariant -/

/-- A granted time is backed: the replica has a row that names its generation
and outlives the granted time by all but the skew, or the registry's clock is
so far on that no reading within the bound lets the replica begin work. -/
def Held (tm : Timing) (rows : List Row) (registry r generation sent : Nat) : Prop :=
  (∃ row ∈ rows, row.replica = r ∧ row.generation = generation ∧
      sent + tm.ttl ≤ row.expires + tm.skew) ∨
    sent + tm.ttl + tm.skew ≤ registry + tm.margin

/-- An open transaction is accounted for: it began within the skew of the
registry's clock, and its replica has a row, or the row lapsed no earlier
than the skew before it began, and then the floor has not passed the replica
or the transaction is past its deadline on every reading within the bound. -/
def Open (tm : Timing) (rows : List Row) (registry floor quiet r generation lapsedAt began : Nat) :
    Prop :=
  began ≤ registry + tm.skew ∧
    ((∃ row ∈ rows, row.replica = r ∧ row.generation = generation) ∨
      (began ≤ lapsedAt + tm.skew ∧ lapsedAt ≤ quiet ∧
        (floor ≤ generation ∨ began + tm.deadline + tm.skew ≤ registry)))

/-- The inductive invariant. -/
structure Inv (tm : Timing) (s : State) : Prop where
  /-- No registration row names a generation below the floor. -/
  rowsFloor : ∀ row ∈ s.rows, s.floor ≤ row.generation
  /-- No row expires more than `ttl` after the registry's clock. -/
  rowsBound : ∀ row ∈ s.rows, row.expires ≤ s.registry + tm.ttl
  /-- The most recent lapse is not in the future. -/
  quietPast : s.quiet ≤ s.registry
  /-- Every granted time is backed. -/
  lease : ∀ r sent, (s.replicas r).granted = some sent →
    Held tm s.rows s.registry r (s.replicas r).generation sent
  /-- Every open transaction is accounted for. -/
  work : ∀ r began, (s.replicas r).work = some began →
    Open tm s.rows s.registry s.floor s.quiet r (s.replicas r).generation
      (s.replicas r).lapsedAt began
  /-- Every commit compared a floor its binary met. -/
  logged : ∀ c ∈ s.commits, c.2 ≤ c.1

/-- The invariant holds before any process starts. -/
theorem Inv.initial (tm : Timing) : Inv tm State.initial :=
  ⟨(fun _ h => nomatch h), (fun _ h => nomatch h), Nat.le_refl _, (fun _ _ h => nomatch h),
    (fun _ _ h => nomatch h), fun _ h => nomatch h⟩

/-- Every step preserves the invariant. -/
theorem Inv.step {tm : Timing} (valid : tm.Valid) {s t : State} (inv : Inv tm s)
    (step : Step tm s t) : Inv tm t := by
  obtain ⟨e, allowed, rfl⟩ := step
  have skewed := valid.skew_covered
  have renewed := valid.renew_in_time
  have waited := valid.wait_covers
  cases e with
  | boot r g =>
    have same : (apply tm s (.boot r g)).replicas r =
        { up := true, generation := g, granted := none, work := none,
          lapsedAt := (s.replicas r).lapsedAt } := State.put_same _ _ _
    have other : ∀ j, j ≠ r → (apply tm s (.boot r g)).replicas j = s.replicas j :=
      fun j hj => State.put_other _ _ hj
    refine ⟨inv.rowsFloor, inv.rowsBound, inv.quietPast, fun j sent hg => ?_,
      fun j began hw => ?_, inv.logged⟩
    · by_cases hj : j = r
      · subst hj
        rw [same] at hg
        cases hg
      · rw [other j hj] at hg ⊢
        exact inv.lease j sent hg
    · by_cases hj : j = r
      · subst hj
        rw [same] at hw
        cases hw
      · rw [other j hj] at hw ⊢
        exact inv.work j began hw
  | heartbeat r sent now ack =>
    obtain ⟨_, hsn, ⟨hlo, _⟩, hfloor, _⟩ := allowed
    have same : (apply tm s (.heartbeat r sent now ack)).replicas r =
        { s.replicas r with granted := if ack then some sent else (s.replicas r).granted } :=
      State.put_same _ _ _
    have other : ∀ j, j ≠ r → (apply tm s (.heartbeat r sent now ack)).replicas j = s.replicas j :=
      fun j hj => State.put_other _ _ hj
    have keep : ∀ row ∈ s.rows, row.replica ≠ r →
        row ∈ (apply tm s (.heartbeat r sent now ack)).rows :=
      fun row hrow hne => List.mem_cons_of_mem _ (List.mem_filter.mpr ⟨hrow, decide_eq_true hne⟩)
    have fresh : (⟨r, (s.replicas r).generation, s.registry + tm.ttl, false⟩ : Row) ∈
        (apply tm s (.heartbeat r sent now ack)).rows := List.mem_cons.mpr (.inl rfl)
    have shape : ∀ row ∈ (apply tm s (.heartbeat r sent now ack)).rows,
        row = ⟨r, (s.replicas r).generation, s.registry + tm.ttl, false⟩ ∨ row ∈ s.rows :=
      fun row hrow => (List.mem_cons.mp hrow).imp id fun h => (List.mem_filter.mp h).1
    refine ⟨fun row hrow => ?_, fun row hrow => ?_, inv.quietPast, fun j sent' hg => ?_,
      fun j began hw => ?_, inv.logged⟩
    · rcases shape row hrow with e | h
      · subst e
        exact hfloor
      · exact inv.rowsFloor row h
    · rcases shape row hrow with e | h
      · subst e
        exact Nat.le_refl _
      · exact inv.rowsBound row h
    · by_cases hj : j = r
      · subst hj
        rw [same] at hg ⊢
        have bound : sent' + tm.ttl ≤ s.registry + tm.ttl + tm.skew := by
          cases ack with
          | true =>
            have e : sent = sent' := Option.some.inj hg
            omega
          | false =>
            rcases inv.lease j sent' hg with ⟨row, hrow, _, _, hb⟩ | hb
            · have := inv.rowsBound row hrow
              omega
            · omega
        exact .inl ⟨_, fresh, rfl, rfl, bound⟩
      · rw [other j hj] at hg ⊢
        rcases inv.lease j sent' hg with ⟨row, hrow, hr, hgn, hb⟩ | hb
        · exact .inl ⟨row, keep row hrow fun e => hj (hr.symm.trans e), hr, hgn, hb⟩
        · exact .inr hb
    · by_cases hj : j = r
      · subst hj
        rw [same] at hw ⊢
        exact ⟨(inv.work j began hw).1, .inl ⟨_, fresh, rfl, rfl⟩⟩
      · rw [other j hj] at hw ⊢
        obtain ⟨hb, hd⟩ := inv.work j began hw
        exact ⟨hb, hd.imp
          (fun ⟨row, hrow, hr, hgn⟩ => ⟨row, keep row hrow fun e => hj (hr.symm.trans e), hr, hgn⟩)
          id⟩
  | evict r =>
    have back : ∀ row' ∈ (apply tm s (.evict r)).rows, ∃ row ∈ s.rows, mark r row = row' :=
      fun row' h => List.mem_map.mp h
    have forth : ∀ row ∈ s.rows, mark r row ∈ (apply tm s (.evict r)).rows :=
      fun row h => List.mem_map_of_mem h
    refine ⟨fun row' h => ?_, fun row' h => ?_, inv.quietPast, fun j sent hg => ?_,
      fun j began hw => ?_, inv.logged⟩
    · obtain ⟨row, hrow, rfl⟩ := back row' h
      rw [mark_generation]
      exact inv.rowsFloor row hrow
    · obtain ⟨row, hrow, rfl⟩ := back row' h
      rw [mark_expires]
      exact inv.rowsBound row hrow
    · rcases inv.lease j sent hg with ⟨row, hrow, hr, hgn, hb⟩ | hb
      · exact .inl ⟨mark r row, forth row hrow, (mark_replica r row).trans hr,
          (mark_generation r row).trans hgn, by rw [mark_expires]; exact hb⟩
      · exact .inr hb
    · obtain ⟨hb, hd⟩ := inv.work j began hw
      exact ⟨hb, hd.imp
        (fun ⟨row, hrow, hr, hgn⟩ =>
          ⟨mark r row, forth row hrow, (mark_replica r row).trans hr,
            (mark_generation r row).trans hgn⟩)
        id⟩
  | lapse r =>
    have same : (apply tm s (.lapse r)).replicas r =
        { s.replicas r with lapsedAt := s.registry } := State.put_same _ _ _
    have other : ∀ j, j ≠ r → (apply tm s (.lapse r)).replicas j = s.replicas j :=
      fun j hj => State.put_other _ _ hj
    have gen : ∀ j,
        ((apply tm s (.lapse r)).replicas j).generation = (s.replicas j).generation := by
      intro j
      by_cases hj : j = r
      · subst hj
        rw [same]
      · rw [other j hj]
    have grant : ∀ j, ((apply tm s (.lapse r)).replicas j).granted = (s.replicas j).granted := by
      intro j
      by_cases hj : j = r
      · subst hj
        rw [same]
      · rw [other j hj]
    have wk : ∀ j, ((apply tm s (.lapse r)).replicas j).work = (s.replicas j).work := by
      intro j
      by_cases hj : j = r
      · subst hj
        rw [same]
      · rw [other j hj]
    have stays : ∀ row ∈ s.rows, lapsing s.registry r row = false →
        row ∈ (apply tm s (.lapse r)).rows :=
      fun row hrow alive => List.mem_filter.mpr ⟨hrow, by simp [alive]⟩
    have was : ∀ row ∈ (apply tm s (.lapse r)).rows, row ∈ s.rows :=
      fun row h => (List.mem_filter.mp h).1
    refine ⟨fun row h => inv.rowsFloor row (was row h), fun row h => inv.rowsBound row (was row h),
      Nat.le_refl _, fun j sent hg => ?_, fun j began hw => ?_, inv.logged⟩
    · rw [grant j] at hg
      rw [gen j]
      rcases inv.lease j sent hg with ⟨row, hrow, hr, hgn, hb⟩ | hb
      · cases gone : lapsing s.registry r row with
        | false => exact .inl ⟨row, stays row hrow gone, hr, hgn, hb⟩
        | true =>
          have past : row.expires ≤ s.registry := by
            simp only [lapsing, Bool.and_eq_true, decide_eq_true_eq] at gone
            exact gone.2
          exact .inr (show sent + tm.ttl + tm.skew ≤ s.registry + tm.margin by omega)
      · exact .inr hb
    · rw [wk j] at hw
      rw [gen j]
      obtain ⟨hb, hd⟩ := inv.work j began hw
      refine ⟨hb, ?_⟩
      rcases hd with ⟨row, hrow, hr, hgn⟩ | ⟨h1, h2, h3⟩
      · cases gone : lapsing s.registry r row with
        | false => exact .inl ⟨row, stays row hrow gone, hr, hgn⟩
        | true =>
          have mine : row.replica = r := by
            simp only [lapsing, Bool.and_eq_true, decide_eq_true_eq] at gone
            exact gone.1
          have jr : j = r := hr.symm.trans mine
          subst jr
          rw [same]
          exact .inr ⟨hb, Nat.le_refl _, .inl (hgn ▸ inv.rowsFloor row hrow)⟩
      · by_cases hj : j = r
        · subst hj
          rw [same]
          exact .inr ⟨hb, Nat.le_refl _, h3⟩
        · rw [other j hj]
          exact .inr ⟨h1, Nat.le_trans h2 inv.quietPast, h3⟩
  | raise f =>
    obtain ⟨_, hrows, hwait⟩ := allowed
    refine ⟨hrows, inv.rowsBound, inv.quietPast, inv.lease, fun j began hw => ?_, inv.logged⟩
    obtain ⟨hb, hd⟩ := inv.work j began hw
    refine ⟨hb, hd.imp id fun ⟨h1, h2, _⟩ => ⟨h1, h2, .inr ?_⟩⟩
    show began + tm.deadline + tm.skew ≤ s.registry
    omega
  | begin r now =>
    obtain ⟨_, _, ⟨hlo, hhi⟩, helig⟩ := allowed
    obtain ⟨sent, hsent, hroom⟩ := eligible_iff.mp helig
    have same : (apply tm s (.begin r now)).replicas r = { s.replicas r with work := some now } :=
      State.put_same _ _ _
    have other : ∀ j, j ≠ r → (apply tm s (.begin r now)).replicas j = s.replicas j :=
      fun j hj => State.put_other _ _ hj
    refine ⟨inv.rowsFloor, inv.rowsBound, inv.quietPast, fun j sent' hg => ?_,
      fun j began hw => ?_, inv.logged⟩
    · by_cases hj : j = r
      · subst hj
        rw [same] at hg ⊢
        exact inv.lease j sent' hg
      · rw [other j hj] at hg ⊢
        exact inv.lease j sent' hg
    · by_cases hj : j = r
      · subst hj
        rw [same] at hw ⊢
        have e : now = began := Option.some.inj hw
        subst e
        rcases inv.lease j sent hsent with ⟨row, hrow, hr, hgn, _⟩ | hb
        · exact ⟨hlo, .inl ⟨row, hrow, hr, hgn⟩⟩
        · omega
      · rw [other j hj] at hw ⊢
        exact inv.work j began hw
  | commit r now =>
    have same : (apply tm s (.commit r now)).replicas r = { s.replicas r with work := none } :=
      State.put_same _ _ _
    have other : ∀ j, j ≠ r → (apply tm s (.commit r now)).replicas j = s.replicas j :=
      fun j hj => State.put_other _ _ hj
    refine ⟨inv.rowsFloor, inv.rowsBound, inv.quietPast, fun j sent' hg => ?_,
      fun j began hw => ?_, fun c hc => ?_⟩
    · by_cases hj : j = r
      · subst hj
        rw [same] at hg ⊢
        exact inv.lease j sent' hg
      · rw [other j hj] at hg ⊢
        exact inv.lease j sent' hg
    · by_cases hj : j = r
      · subst hj
        rw [same] at hw
        cases hw
      · rw [other j hj] at hw ⊢
        exact inv.work j began hw
    · rcases List.mem_cons.mp hc with e | hc
      · subst e
        exact allowed.2.2
      · exact inv.logged c hc
  | abort r =>
    have same : (apply tm s (.abort r)).replicas r = { s.replicas r with work := none } :=
      State.put_same _ _ _
    have other : ∀ j, j ≠ r → (apply tm s (.abort r)).replicas j = s.replicas j :=
      fun j hj => State.put_other _ _ hj
    refine ⟨inv.rowsFloor, inv.rowsBound, inv.quietPast, fun j sent' hg => ?_,
      fun j began hw => ?_, inv.logged⟩
    · by_cases hj : j = r
      · subst hj
        rw [same] at hg ⊢
        exact inv.lease j sent' hg
      · rw [other j hj] at hg ⊢
        exact inv.lease j sent' hg
    · by_cases hj : j = r
      · subst hj
        rw [same] at hw
        cases hw
      · rw [other j hj] at hw ⊢
        exact inv.work j began hw
  | crash r =>
    have same : (apply tm s (.crash r)).replicas r =
        { s.replicas r with up := false, granted := none, work := none } := State.put_same _ _ _
    have other : ∀ j, j ≠ r → (apply tm s (.crash r)).replicas j = s.replicas j :=
      fun j hj => State.put_other _ _ hj
    refine ⟨inv.rowsFloor, inv.rowsBound, inv.quietPast, fun j sent' hg => ?_,
      fun j began hw => ?_, inv.logged⟩
    · by_cases hj : j = r
      · subst hj
        rw [same] at hg
        cases hg
      · rw [other j hj] at hg ⊢
        exact inv.lease j sent' hg
    · by_cases hj : j = r
      · subst hj
        rw [same] at hw
        cases hw
      · rw [other j hj] at hw ⊢
        exact inv.work j began hw
  | elapse n =>
    refine ⟨inv.rowsFloor, fun row h => ?_, ?_, fun j sent hg => ?_, fun j began hw => ?_,
      inv.logged⟩
    · have := inv.rowsBound row h
      show row.expires ≤ s.registry + n + tm.ttl
      omega
    · exact Nat.le_trans inv.quietPast (Nat.le_add_right _ _)
    · refine (inv.lease j sent hg).imp id fun hb => ?_
      show sent + tm.ttl + tm.skew ≤ s.registry + n + tm.margin
      omega
    · obtain ⟨hb, hd⟩ := inv.work j began hw
      refine ⟨?_, hd.imp id fun ⟨h1, h2, h3⟩ => ⟨h1, h2, h3.imp id fun late => ?_⟩⟩
      · show began ≤ s.registry + n + tm.skew
        omega
      · show began + tm.deadline + tm.skew ≤ s.registry + n
        omega

/-- The invariant holds in every reachable state. -/
theorem Inv.reach {tm : Timing} (valid : tm.Valid) {s : State}
    (reach : Star (Step tm) State.initial s) : Inv tm s :=
  Star.invariant (inv := Inv tm) (fun _ _ inv step => inv.step valid step) reach (Inv.initial tm)

/-! ## Safety -/

variable {tm : Timing}

/-- A replica that may begin work has a registration row naming its
generation, and its binary is at or above the floor. No contracting step has
passed a replica that can still start a transaction. -/
theorem begin_supported (valid : tm.Valid) {s : State} (inv : Inv tm s) {r now : Nat}
    (allowed : Allowed tm s (.begin r now)) :
    s.floor ≤ (s.replicas r).generation ∧ ∃ row ∈ s.rows, row.replica = r := by
  obtain ⟨_, _, ⟨_, hhi⟩, helig⟩ := allowed
  obtain ⟨sent, hsent, hroom⟩ := eligible_iff.mp helig
  have := valid.skew_covered
  rcases inv.lease r sent hsent with ⟨row, hrow, hr, hgn, _⟩ | hb
  · exact ⟨hgn ▸ inv.rowsFloor row hrow, row, hrow, hr⟩
  · omega

/-- A replica with no registration row cannot begin work, on any reading of
its clock within the skew bound of the registry's. -/
theorem unregistered_cannot_begin (valid : tm.Valid) {s : State} (inv : Inv tm s) {r : Nat}
    (none : ∀ row ∈ s.rows, row.replica ≠ r) (now : Nat) : ¬ Allowed tm s (.begin r now) :=
  fun allowed =>
    let ⟨_, row, hrow, hr⟩ := begin_supported valid inv allowed
    none row hrow hr

/-- Once every row of a replica has passed its expiry and the lapse removes
them, the replica cannot begin work on any reading within the bound. It
stopped by its own clock before the registry removed the row, without being
told. -/
theorem lapsed_replica_stopped (valid : tm.Valid) {s : State} (inv : Inv tm s) {r : Nat}
    (allowed : Allowed tm s (.lapse r))
    (expired : ∀ row ∈ s.rows, row.replica = r → row.expires ≤ s.registry) (now : Nat) :
    ¬ Allowed tm (apply tm s (.lapse r)) (.begin r now) := by
  refine unregistered_cannot_begin valid (inv.step valid ⟨.lapse r, allowed, rfl⟩) ?_ now
  intro row hrow hr
  obtain ⟨hold, alive⟩ := List.mem_filter.mp hrow
  have := expired row hold hr
  simp [lapsing, hr, this] at alive

/-- A transaction that is within its deadline, on a reading of its replica's
clock within the bound, belongs to a binary at or above the floor. -/
theorem timely_supported {s : State} (inv : Inv tm s) {r now : Nat}
    (agree : near tm now s.registry) (within : timely tm (s.replicas r) now = true) :
    s.floor ≤ (s.replicas r).generation := by
  obtain ⟨began, hw, hnow⟩ := timely_iff.mp within
  obtain ⟨_, hhi⟩ := agree
  obtain ⟨_, hd⟩ := inv.work r began hw
  rcases hd with ⟨row, hrow, _, hgn⟩ | ⟨_, _, ok | late⟩
  · exact hgn ▸ inv.rowsFloor row hrow
  · exact ok
  · omega

/-- In every reachable state the commit guard and the deadline agree: a
commit is allowed exactly when the transaction is within its deadline on a
reading within the bound. The guard, which is what makes safety exact, never
refuses such a transaction, so a rollout that follows the rule forces no
abort. -/
theorem commit_iff_timely {s : State} (inv : Inv tm s) {r now : Nat} :
    Allowed tm s (.commit r now) ↔
      near tm now s.registry ∧ timely tm (s.replicas r) now = true :=
  ⟨fun ⟨agree, within, _⟩ => ⟨agree, within⟩,
    fun ⟨agree, within⟩ => ⟨agree, within, timely_supported inv agree within⟩⟩

/-- Every commit compared a floor its binary met: no transaction begun by a
binary that a contracting step excluded commits after that step. -/
theorem commits_supported (valid : tm.Valid) {s : State} (reach : Star (Step tm) State.initial s)
    {c : Nat × Nat} (committed : c ∈ s.commits) : c.2 ≤ c.1 :=
  (Inv.reach valid reach).logged c committed

/-- When the floor is raised, a replica whose binary is below the new floor
cannot begin work afterwards and has no transaction within its deadline, on
any reading within the bound. The floor moves past a replica only after the
replica has stopped. -/
theorem raise_excludes_only_stopped (valid : tm.Valid) {s : State} (inv : Inv tm s) {f : Nat}
    (allowed : Allowed tm s (.raise f)) {r : Nat} (below : (s.replicas r).generation < f)
    (now : Nat) :
    ¬ Allowed tm (apply tm s (.raise f)) (.begin r now) ∧
      (near tm now s.registry → timely tm (s.replicas r) now = false) := by
  have after : Inv tm (apply tm s (.raise f)) := inv.step valid ⟨.raise f, allowed, rfl⟩
  refine ⟨fun h => ?_, fun agree => ?_⟩
  · have : f ≤ (s.replicas r).generation := (begin_supported valid after h).1
    omega
  · cases within : timely tm (s.replicas r) now with
    | false => rfl
    | true =>
      have : f ≤ (s.replicas r).generation :=
        timely_supported (s := apply tm s (.raise f)) after agree within
      omega

/-! ## Exits -/

/-- Every registration row can be removed: time passes its expiry and it
lapses. No registration, evicted or not, is held for ever. -/
theorem row_can_lapse (tm : Timing) {s : State} {row : Row} (held : row ∈ s.rows) :
    CanReach (Step tm) (fun t => row ∉ t.rows) s := by
  refine .after ⟨.elapse row.expires, trivial, rfl⟩
    (.after ⟨.lapse row.replica, ⟨row, held, rfl, Nat.le_add_left _ _⟩, rfl⟩ (.now ?_))
  intro still
  have alive := (List.mem_filter.mp still).2
  have gone : lapsing (s.registry + row.expires) row.replica row = true := by
    simp [lapsing]
  rw [show (apply tm s (.elapse row.expires)).registry = s.registry + row.expires from rfl,
    gone] at alive
  cases alive

/-- Once no registration row is below the new floor, the floor can be raised
after the wait. A contracting step is never blocked for good. -/
theorem floor_can_rise {s : State} (inv : Inv tm s) {f : Nat} (higher : s.floor < f)
    (clear : ∀ row ∈ s.rows, f ≤ row.generation) :
    CanReach (Step tm) (fun t => t.floor = f) s := by
  refine .after ⟨.elapse tm.wait, trivial, rfl⟩
    (.after ⟨.raise f, ⟨higher, clear, ?_⟩, rfl⟩ (.now rfl))
  have := inv.quietPast
  show s.quiet + tm.wait ≤ s.registry + tm.wait
  omega

/-! ## What the rules prevent -/

/-- Eviction that deletes the row at once, instead of leaving it to lapse. -/
def evictDeletesApply (tm : Timing) (s : State) : Event → State
  | .evict r => { s with rows := s.rows.filter (·.replica ≠ r) }
  | e => apply tm s e

/-- The step relation with eviction by deletion. -/
abbrev EvictDeletesStep (tm : Timing) : State → State → Prop :=
  StepOf (Allowed tm) (evictDeletesApply tm)

/-- If eviction deletes the row, the floor passes a replica that may still
begin work. Replica 1, at generation 1, heartbeats and is granted until 120
on its clock. An operator evicts it and the row is deleted. Nothing is now
below a floor of 2, so 40 seconds later the floor is raised. Replica 1 has
heard nothing; by its own clock it has 65 seconds left, and it begins a
transaction against a schema its binary does not support. -/
theorem eviction_by_delete_lets_floor_pass :
    ∃ t, Star (EvictDeletesStep Timing.standard) State.initial t ∧
      Allowed Timing.standard t (.begin 1 40) ∧ (t.replicas 1).generation < t.floor :=
  ⟨run (evictDeletesApply Timing.standard) State.initial
      [.boot 1 1, .heartbeat 1 0 0 true, .evict 1, .elapse 40, .raise 2],
    run_star (permit := fun s e => decide (Allowed Timing.standard s e))
      (fun _ _ h => of_decide_eq_true h) (by decide), by decide, by decide⟩

/-- Raising the floor without waiting after a lapse. -/
def HastyAllowed (tm : Timing) (s : State) : Event → Prop
  | .raise f => s.floor < f ∧ ∀ row ∈ s.rows, f ≤ row.generation
  | e => Allowed tm s e

/-- Whether a step under the hasty rule is allowed is decided by its guard. -/
instance (tm : Timing) (s : State) (e : Event) : Decidable (HastyAllowed tm s e) := by
  cases e <;> unfold HastyAllowed <;> infer_instance

/-- The step relation without the wait. -/
abbrev HastyStep (tm : Timing) : State → State → Prop := StepOf (HastyAllowed tm) (apply tm)

/-- If the floor is raised as soon as the last old row lapses, a transaction
within its deadline belongs to a binary below the floor. Replica 1 begins a
transaction at 104, just inside its registration, and then stops
heartbeating. Its row lapses at 120 and the floor is raised at once. At 120
the transaction is 16 seconds old, well within the 30 second deadline, so
the replica will try to commit it; only the commit guard refuses. With the
wait, the guard is never what stops a commit (`commit_iff_timely`). -/
theorem no_wait_forces_abort :
    ∃ t, Star (HastyStep Timing.standard) State.initial t ∧
      near Timing.standard 120 t.registry ∧ timely Timing.standard (t.replicas 1) 120 = true ∧
      (t.replicas 1).generation < t.floor ∧ ¬ Allowed Timing.standard t (.commit 1 120) :=
  ⟨run (apply Timing.standard) State.initial
      [.boot 1 1, .heartbeat 1 0 0 true, .elapse 104, .begin 1 104, .elapse 16, .lapse 1,
       .raise 2],
    run_star (permit := fun s e => decide (HastyAllowed Timing.standard s e))
      (fun _ _ h => of_decide_eq_true h) (by decide), by decide, by decide, by decide, by decide⟩

end Hub.Lifecycle.Registration
