import Hub.Cache.Created

/-!
# Everything collectable is collected

`Hub.Cache.Reclaim` shows one apply can run. This module follows the apply
to its end and removes the hypotheses: from **every reachable state** a run
ends with the bytes gone.

## One sweep

A sweep (`sweep_run`) starts in a ready cache (`Hub.Cache.Ready`). A marker
completes the computed closure, a planner records a plan, the applier
applies it, workers finish every deletion job it created, and the sweeper
closes their requests. `Swept` says what holds afterwards: every store path
the plan listed is tombstoned and its narinfo is gone from every placement,
recorded missing, and charged nothing; and so is every archive the plan
listed as an orphan, or that a tombstone names, once no active object
shares it.

The apply creates each job because the plan is closed from above and
ordered referrers first (`Hub.Cache.sweep_cover`); the jobs succeed because
none is unfinished when the apply runs (`Hub.Cache.apply_drain`). A
location the inventory found empty has nothing to delete and is charged
nothing already (`Rested.cleared`).

## The three consequences

* **Orphan archives** (`orphans_can_be_reclaimed`). For any reading of the
  clock, a run ends with no recorded orphan past its grace at that reading:
  a plan lists every such orphan, the sweep deletes them, and the next
  inventory, finding them gone, drops their records. An orphan's archive is
  named by no catalog row (`Hub.Cache.Stored`), so nothing can keep it.
* **Tombstones** (`tombstones_can_be_reaped`). For any store path, a run
  ends with the path absent from the catalog or active again. A tombstone's
  narinfo is already gone in a ready cache. Its archive may not be: its
  deletion may have been given up, or have been skipped while a narinfo
  deletion was outstanding. Every apply tries the archives of earlier
  tombstones again, so a sweep with an empty plan removes it, and the reaper
  then forgets the row.
* **Unrooted objects** (`unrooted_can_be_reclaimed`). A run reaches a ready
  cache, and from there, for any cutoff at or after the bound the roots
  settled at, one sweep tombstones every active object the roots at that
  cutoff do not reach, deletes its narinfo on every placement, and deletes
  its archive on every placement unless an active object still shares it.
  The plan is all of them at once, sorted referrers first by a rank of the
  reference graph, which closes it from above. Each location ends
  `Hub.Cache.Cleared`: nothing stored, recorded missing, charged nothing, so
  the quota is returned.

The planner's clock and the reaper's clock are their own: the runs pick
readings past every grace and retention involved. The run to a ready cache
drops only roots that keep nothing alive (`Hub.Cache.Roots.can_settle`).

## Theorems

* `gcApply_eq`: the state an apply of a found plan leaves.
* `Rested.cleared`: in a rested cache an empty location is cleared.
* `coverable_free`, `coveredNars_free`: with no ticket holding, an
  inventory covers no ticket.
* `Swept.row`, `Swept.image`: the catalog after a sweep, row by row.
* `sweep_run`: **a ready cache can run one whole sweep.**
* `orphans_can_be_reclaimed`: **every recorded orphan past its grace can be
  reclaimed**, from every reachable state.
* `tombstones_can_be_reaped`: **every tombstone can be reaped**, from every
  reachable state.
* `candidateOf_hash`, `mem_unmarked`: the plan that lists every unmarked
  active object.
* `unrooted_swept`: one sweep of a ready cache collects every unrooted
  object, bytes included.
* `unrooted_can_be_reclaimed`: **every unrooted object can be collected,
  bytes included**, from every reachable state.
-/

namespace Hub.Cache

variable [Placements]

variable {w : World} {tm : Timing} {s : State}

/-! ## Frames -/

/-- The state an apply of a found plan leaves. -/
theorem gcApply_eq {plan now : Nat} {p : Plan} (found : findPlan s.plans plan = some p) :
    apply .strict w tm s (.gcApply plan now) =
      { s with
        epoch := s.epoch + 1
        objects := s.objects.map (tombstone (applied .strict w s p) now)
        jobs := ⟨s.jobs.jobs ++ applyJobs .strict w s p now⟩
        presence := markDeleting s.presence (applyJobs .strict w s p now)
        plans := s.plans.map fun q =>
          if q.id = plan then
            { q with
              applied := true
              skipped := (p.candidates.map (·.hash)).filter fun h =>
                !decide (h ∈ applied .strict w s p) }
          else q
        claims := s.claims ++ [⟨s.epoch, plan⟩] } := by
  simp only [apply, found]

/-- **In a rested cache an empty location is cleared**: it is recorded
missing, and nothing is charged for it, because a charge is explained by a
stored object, an unfinished job, or a leak record, and there is none. -/
theorem Rested.cleared {bound : Nat} (rested : Rested w tm bound s) {l : Loc}
    (empty : s.store l = none) : Cleared s l := by
  refine ⟨empty, by rw [rested.exact l, empty]; rfl, ?_⟩
  by_cases free : chargeAt s.ledger l = 0
  · exact free
  · rcases (ChargeInv.reach rested.reach).charged l free with stored | ⟨j, hj, live, _⟩ | ⟨x, hx, _⟩
    · exact absurd empty stored
    · rw [all_terminal rested.noLive j hj] at live
      cases live
    · rw [rested.leaks] at hx
      cases hx

/-- A ticket that does not hold is covered by no attempt. -/
theorem coverable_free {t : Ticket} (free : t.holds = false) (attempt : Nat) :
    t.coverable attempt = false := by
  unfold Ticket.coverable
  cases hp : t.phase <;> simp [hp, Ticket.holds, Ticket.active, Ticket.uncovered] at free ⊢

/-- With no ticket holding, an inventory covers no archive's ticket. -/
theorem coveredNars_free {tickets : List Ticket} (noHolds : anyHolds tickets = false)
    (attempt : Nat) : coveredNars attempt tickets = [] := by
  simp only [anyHolds, List.any_eq_false, Bool.not_eq_true] at noHolds
  simp only [coveredNars, List.filterMap_eq_nil_iff]
  intro t ht
  simp [coverable_free (noHolds t ht) attempt]

/-! ## One sweep -/

/-- The catalog after a sweep: every row stamped by the mark, and the listed
store paths tombstoned. -/
def sweptObjects (w : World) (s : State) (cutoff now : Nat) (hashes : List Hash) : List Obj :=
  (s.objects.map (stamp cutoff (markSet w s.objects (Roots.activeAt s.roots cutoff)))).map
    (tombstone hashes now)

/-- What one whole sweep of a ready cache leaves. -/
structure Swept (w : World) (tm : Timing) (s u : State) (cutoff now : Nat) (hashes : List Hash)
    (orphans : List NarId) : Prop where
  /-- The state is reachable. -/
  reach : Reachable w tm u
  /-- No deletion job is unfinished. -/
  noLive : anyLive u.jobs.jobs = false
  /-- No delete request may still land. -/
  noFlying : anyFlying u.receipts = false
  /-- The catalog is the old one, stamped and with the listed store paths
  tombstoned. -/
  objects : u.objects = sweptObjects w s cutoff now hashes
  /-- The tickets are unchanged. -/
  tickets : u.tickets = s.tickets
  /-- The roots are unchanged. -/
  roots : u.roots = s.roots
  /-- The orphan records are unchanged. -/
  orphanRows : u.orphans = s.orphans
  /-- The inventory rows are unchanged. -/
  inventory : u.inventory = s.inventory
  /-- A presence row is what it was, or `missing`. -/
  presence : ∀ l, u.presence l = s.presence l ∨ u.presence l = .missing
  /-- Every listed store path's narinfo is cleared on every placement. -/
  narinfos : ∀ h ∈ hashes, ∀ p, Cleared u ⟨p, .narinfo h⟩
  /-- A listed orphan archive, or a tombstone's archive, that no active
  object shares is cleared on every placement. -/
  nars : ∀ n, (n ∈ orphans ∨ ∃ o ∈ u.objects, o.active = false ∧ w.narOf o.hash = n) →
    (∀ o ∈ u.objects, w.narOf o.hash = n → o.active = false) → ∀ p, Cleared u ⟨p, .nar n⟩

/-- A row after a sweep comes from a row before it with the same hash, and
if it is active, that row was active and not listed. -/
theorem Swept.row {u : State} {cutoff now : Nat} {hashes : List Hash} {orphans : List NarId}
    (swept : Swept w tm s u cutoff now hashes orphans) {o : Obj} (ho : o ∈ u.objects) :
    ∃ o0 ∈ s.objects, o0.hash = o.hash ∧ (o.active = true → o0.active = true ∧ o0.hash ∉ hashes) := by
  rw [swept.objects] at ho
  obtain ⟨o1, ho1, rfl⟩ := List.mem_map.mp ho
  obtain ⟨o0, ho0, rfl⟩ := List.mem_map.mp ho1
  refine ⟨o0, ho0, by simp, fun act => ?_⟩
  have survivor := tombstone_survivor act
  simpa using survivor

/-- A row before a sweep has a row after it with the same hash, tombstoned
if the row was a tombstone or its hash was listed. -/
theorem Swept.image {u : State} {cutoff now : Nat} {hashes : List Hash} {orphans : List NarId}
    (swept : Swept w tm s u cutoff now hashes orphans) {o0 : Obj} (ho0 : o0 ∈ s.objects) :
    ∃ o ∈ u.objects, o.hash = o0.hash ∧
      (o0.active = false ∨ o0.hash ∈ hashes → o.active = false) := by
  refine ⟨tombstone hashes now
    (stamp cutoff (markSet w s.objects (Roots.activeAt s.roots cutoff)) o0), ?_, by simp,
    fun why => ?_⟩
  · rw [swept.objects]
    exact List.mem_map_of_mem (List.mem_map_of_mem ho0)
  · rcases why with dead | listed
    · exact tombstone_dead (by simpa using dead)
    · exact tombstone_listed (by simpa using listed)

/-- **A ready cache can run one whole sweep.** For any cutoff from the bound
on and any plan the planner may record over the computed closure, a marker,
the planner, the applier, the workers, and the sweeper run to a state in
which every listed store path is tombstoned with its narinfo cleared on
every placement, and every listed orphan archive and every tombstone's
archive that no active object shares is cleared too. -/
theorem sweep_run (valid : tm.Valid) (ttl : 0 < tm.planTtl) {bound : Nat}
    (ready : Ready w tm bound s) {cutoff now : Nat} (late : bound ≤ cutoff)
    {candidates : List Candidate} {orphans : List NarId}
    (eligible : ∀ c ∈ candidates,
      c.eligible
          (s.objects.map (stamp cutoff (markSet w s.objects (Roots.activeAt s.roots cutoff))))
          (markSet w s.objects (Roots.activeAt s.roots cutoff)) = true ∧
        c.aged tm.unreferencedGrace now = true)
    (closed : closedAbove w
      (s.objects.map (stamp cutoff (markSet w s.objects (Roots.activeAt s.roots cutoff))))
      (candidates.map (·.hash)) = true)
    (ordered : referrersFirst w (candidates.map (·.hash)) = true)
    (recorded : ∀ n ∈ orphans, ∃ x ∈ s.orphans, x.nar = n ∧ x.since + tm.orphanGrace ≤ now) :
    ∃ u, Star (Step w tm) s u ∧ Swept w tm s u cutoff now (candidates.map (·.hash)) orphans := by
  let marks := markSet w s.objects (Roots.activeAt s.roots cutoff)
  let stamped := s.objects.map (stamp cutoff marks)
  let hashes := candidates.map (·.hash)
  let s3 := planned w tm s cutoff now candidates orphans
  let p := planOver tm s now candidates orphans
  let objs := stamped.map (tombstone hashes now)
  let listed := orphans.filter fun n => isOrphan s.orphans n
  let held : Key → Bool := fun k => Policy.strict.applyFencesTickets && holdsOn w s.tickets k

  -- A marker and a planner record the plan; the applier applies it.
  have run3 : Star (Step w tm) s s3 :=
    auto_run (plan_run ready.inventoried (ready.toRested.clean late) eligible closed ordered recorded)
  have reach3 : Reachable w tm s3 := Star.trans ready.reach run3
  have found : findPlan s3.plans (nextPlan s) = some p := planned_found w tm s cutoff now _ _
  have ok : allowed .strict w tm s3 (.gcApply (nextPlan s) now) = true :=
    planned_apply_allowed ready.reach ttl ready.inventoried ready.idle ready.enabled ready.fresh
      fun c hc => (eligible c hc).1
  have noLive3 : anyLive s3.jobs.jobs = false := ready.noLive
  have whole : applied .strict w s3 p = hashes :=
    apply_takes_whole_plan (s := s3) (p := p)
      (fun c _ => ⟨free_of_no_holds ready.noHolds _, free_of_no_holds ready.noHolds _⟩)
      ordered closed
  have jobsEq : applyJobs .strict w s3 p now =
      keyJobs w objs s.presence s.epoch true held s.jobs.jobs (applyKeys w objs hashes listed) := by
    unfold applyJobs
    rw [whole]
    rfl

  -- Workers finish every job; the sweeper closes every request.
  obtain ⟨t, runT, reachT, quietT, worked, cleared⟩ :=
    apply_drain valid.job_valid reach3 noLive3 found ok
  obtain ⟨u, runU, noFlying, frameU⟩ :=
    close_frame (w := w) (tm := tm) (ReceiptsUnique.reach reachT) quietT
  rw [gcApply_eq found] at worked runT
  have frameT := worked.frame

  -- Every location the apply was to clear has a job, and the job cleared it.
  have sw : Sweep w stamped s.presence hashes :=
    { settled := fun l i bad => by
        rw [ready.exact l] at bad
        cases stored : s.store l <;> simp [stored, Pres.ofObserved] at bad
      tombs := fun o ho dead p => by
        obtain ⟨o0, ho0, rfl⟩ := List.mem_map.mp ho
        have gone := ready.tombs o0 ho0 (by simpa using dead) p
        rw [stamp_hash, ready.exact, gone]
        rfl
      closed := closed
      ordered := referrersFirst_iff.mp ordered }
  have free : ∀ k, held k = false := fun k => by
    show (Policy.strict.applyFencesTickets && holdsOn w s.tickets k) = false
    rw [free_of_no_holds ready.noHolds k, Bool.and_false]
  obtain ⟨coverNarinfo, coverNar⟩ := sweep_cover (epoch := s.epoch) sw now free s.jobs.jobs listed
  rw [← jobsEq] at coverNarinfo coverNar
  have fromJob : ∀ l,
      (∃ x ∈ s.jobs.jobs ++ applyJobs .strict w s3 p now, DelJob.live x = true ∧ x.id.loc = l) →
        Cleared t l := by
    rintro l ⟨x, hx, live, rfl⟩
    rcases List.mem_append.mp hx with old | new
    · have done := all_terminal ready.noLive x old
      simp [DelJob.live, done] at live
    · exact cleared x new
  have untouched : ∀ l, (¬ ∃ j ∈ applyJobs .strict w s3 p now, j.id.loc = l) →
      markDeleting s.presence (applyJobs .strict w s3 p now) l = s.presence l := by
    intro l unmade
    have unfound : (applyJobs .strict w s3 p now).find? (fun j => decide (j.id.loc = l)) = none := by
      simp only [List.find?_eq_none, decide_eq_true_eq]
      exact fun j hj at_ => unmade ⟨j, hj, at_⟩
    unfold markDeleting
    rw [unfound]
  have gone : ∀ l, s.store l = none → Cleared t l := by
    intro l empty
    by_cases made : ∃ j ∈ applyJobs .strict w s3 p now, j.id.loc = l
    · obtain ⟨j, hj, rfl⟩ := made
      exact cleared j hj
    · have base := ready.toRested.cleared empty
      exact worked.cleared ⟨base.1, (untouched l made).trans base.2.1, base.2.2⟩
  have either : ∀ l, (∀ i, s.presence l = .present i →
      ∃ x ∈ s.jobs.jobs ++ applyJobs .strict w s3 p now, DelJob.live x = true ∧ x.id.loc = l) →
        Cleared t l := by
    intro l covered
    cases stored : s.store l with
    | none => exact gone l stored
    | some i => exact fromJob l (covered i (by rw [ready.exact l, stored]; rfl))

  -- The closing run changes only the receipts.
  have storeU : u.store = t.store := by have same := congrArg State.store frameU; exact same
  have presU : u.presence = t.presence := by have same := congrArg State.presence frameU; exact same
  have ledgerU : u.ledger = t.ledger := by have same := congrArg State.ledger frameU; exact same
  have jobsU : u.jobs = t.jobs := by have same := congrArg State.jobs frameU; exact same
  have objectsU : u.objects = objs := by
    have closing := congrArg State.objects frameU
    have working := congrArg State.objects frameT
    have applying : (s.objects.map (stamp cutoff marks)).map
        (tombstone (applied .strict w s3 p) now) = objs := by rw [whole]
    exact (closing.trans working).trans applying
  have clearedU : ∀ l, Cleared t l → Cleared u l := fun l c =>
    ⟨by rw [storeU]; exact c.1, by rw [presU]; exact c.2.1, by rw [ledgerU]; exact c.2.2⟩

  refine ⟨u, (run3.trans (Star.head ⟨_, ok, (gcApply_eq found).symm⟩ runT)).trans (auto_run runU),
    { reach := Star.trans reachT (auto_run runU)
      noLive := by rw [jobsU]; exact quietT
      noFlying := noFlying
      objects := objectsU
      tickets := by
        have closing := congrArg State.tickets frameU
        have working := congrArg State.tickets frameT
        exact closing.trans working
      roots := by
        have closing := congrArg State.roots frameU
        have working := congrArg State.roots frameT
        exact closing.trans working
      orphanRows := by
        have closing := congrArg State.orphans frameU
        have working := congrArg State.orphans frameT
        exact closing.trans working
      inventory := by
        have closing := congrArg State.inventory frameU
        have working := congrArg State.inventory frameT
        exact closing.trans working
      presence := fun l => ?_
      narinfos := fun h hh q => clearedU _ (either _ fun i seen => ?_)
      nars := fun n why dead q => clearedU _ (either _ fun i seen => ?_) }⟩
  · rw [presU]
    by_cases made : ∃ j ∈ applyJobs .strict w s3 p now, j.id.loc = l
    · obtain ⟨j, hj, rfl⟩ := made
      exact .inr (cleared j hj).2.1
    · rcases worked.presence l with same | missing
      · exact .inl (same.trans (untouched l made))
      · exact .inr missing
  · have settling := coverNarinfo h hh q
    simp only [narinfoSettling, Bool.or_eq_true, decide_eq_true_eq, List.any_eq_true,
      Bool.and_eq_true] at settling
    rcases settling with missing | ⟨x, hx, live, at_⟩
    · rw [seen] at missing
      cases missing
    · exact ⟨x, hx, live, at_⟩
  · rw [objectsU] at why dead
    refine coverNar n ?_ dead q i seen
    rcases why with orphan | ⟨o, ho, gone', names⟩
    · refine List.mem_append_right _ (List.mem_filter.mpr ⟨orphan, ?_⟩)
      obtain ⟨x, hx, named, _⟩ := recorded n orphan
      simp only [isOrphan, List.any_eq_true, decide_eq_true_eq]
      exact ⟨x, hx, named⟩
    · exact List.mem_append_left _
        (List.mem_map.mpr ⟨o, List.mem_filter.mpr ⟨ho, by simp [gone']⟩, names⟩)

/-! ## Orphan archives -/

/-- **Every recorded orphan past its grace can be reclaimed.** For any
reading of the clock, from every reachable state a run ends with no recorded
orphan past its grace at that reading: a plan lists every such orphan, the
apply creates its deletion jobs, the workers delete the archive from every
placement, and the next inventory drops the record. -/
theorem orphans_can_be_reclaimed (valid : tm.Valid) (ttl : 0 < tm.planTtl)
    (reach : Reachable w tm s) (now : Nat) :
    CanReach (Step w tm) (fun t => ∀ x ∈ t.orphans, now < x.since + tm.orphanGrace) s := by
  obtain ⟨bound, a, runA, ready⟩ := can_become_ready valid ttl reach
  let due := (a.orphans.filter fun x => decide (x.since + tm.orphanGrace ≤ now)).map (·.nar)
  obtain ⟨u, runU, swept⟩ :=
    sweep_run valid ttl ready (Nat.le_refl bound) (now := now) (candidates := []) (orphans := due)
      (fun _ h => nomatch h) (by simp [closedAbove]) rfl
      (fun n hn => by
        obtain ⟨x, hx, rfl⟩ := List.mem_map.mp hn
        obtain ⟨mem, old⟩ := List.mem_filter.mp hx
        exact ⟨x, mem, rfl, by simpa using old⟩)
  have runV : Star (Step w tm) u (published w tm u) :=
    inventory_exact valid.lease_pos swept.noLive swept.noFlying
      (by rw [swept.inventory]; exact ready.idle)
  refine .extend ((runA.trans runU).trans runV) (.now fun x hx => ?_)
  have rows : x ∈ publishOrphans w u.store (u.inventory.begun + 1) 0 u.tickets
      (publishObjects u.store (u.inventory.begun + 1) u.tickets u.objects) u.orphans := hx
  have noHolds : anyHolds u.tickets = false := by rw [swept.tickets]; exact ready.noHolds
  simp only [publishOrphans, coveredNars_free noHolds, List.filter_nil, List.eraseDups_nil,
    List.map_nil, List.append_nil, List.mem_filter, Bool.and_eq_true] at rows
  obtain ⟨mem, seen, _⟩ := rows
  rw [swept.orphanRows] at mem
  by_cases old : x.since + tm.orphanGrace ≤ now
  · -- The sweep deleted the archive everywhere, so the inventory did not see it.
    have listed : x.nar ∈ due :=
      List.mem_map_of_mem (List.mem_filter.mpr ⟨mem, by simpa using old⟩)
    have unnamed := (Stored.reach ready.reach).orphans x mem
    simp only [named, List.any_eq_false, decide_eq_true_eq] at unnamed
    have gone := swept.nars x.nar (.inl listed) fun o ho names => by
      obtain ⟨o0, ho0, same, _⟩ := swept.row ho
      exact absurd (same ▸ names) (unnamed o0 ho0)
    simp only [observedNar, List.any_eq_true] at seen
    obtain ⟨q, _, stored⟩ := seen
    rw [(gone q).1] at stored
    cases stored
  · omega

/-! ## Tombstones -/

/-- **Every tombstone can be reaped.** For any store path, from every
reachable state a run ends with the path absent from the catalog or active
again. If its archive is still stored, because its deletion was given up or
never started, a later apply deletes it first. -/
theorem tombstones_can_be_reaped (valid : tm.Valid) (ttl : 0 < tm.planTtl)
    (reach : Reachable w tm s) (h : Hash) :
    CanReach (Step w tm)
      (fun t => catalogued t.objects h = false ∨ isActive t.objects h = true) s := by
  obtain ⟨bound, a, runA, ready⟩ := can_become_ready valid ttl reach
  refine .extend runA ?_
  cases act : isActive a.objects h with
  | true => exact .now (.inr act)
  | false =>
  cases known : catalogued a.objects h with
  | false => exact .now (.inl known)
  | true =>
  obtain ⟨u, runU, swept⟩ :=
    sweep_run valid ttl ready (Nat.le_refl bound) (now := 0) (candidates := []) (orphans := [])
      (fun _ h => nomatch h) (by simp [closedAbove]) rfl (fun _ h => nomatch h)
  let clock := (u.objects.filterMap (·.tombstoned)).sum + tm.tombstoneRetention
  simp only [catalogued, List.any_eq_true, decide_eq_true_eq] at known
  obtain ⟨o0, ho0, rfl⟩ := known
  have dead0 : ∀ x ∈ a.objects, x.hash = o0.hash → x.active = false := inactive_iff.mp act
  have dead : ∀ x ∈ u.objects, x.hash = o0.hash → x.active = false := by
    intro x hx same
    obtain ⟨x0, hx0, same0, survives⟩ := swept.row hx
    cases alive : x.active with
    | false => rfl
    | true =>
      have was := (survives alive).1
      rw [dead0 x0 hx0 (same0.trans same)] at was
      cases was
  obtain ⟨o, ho, same, _⟩ := swept.image ho0
  have narinfoGone : ∀ q, u.presence ⟨q, .narinfo o0.hash⟩ = .missing := by
    intro q
    rcases swept.presence ⟨q, .narinfo o0.hash⟩ with kept | missing
    · rw [kept, ready.exact, ready.tombs o0 ho0 (dead0 o0 ho0 rfl) q]
      rfl
    · exact missing
  refine .extend runU (.after ⟨.reap o0.hash clock, ?_, rfl⟩ (.now (.inl ?_)))
  · simp only [allowed, Bool.and_eq_true, Bool.or_eq_true, Bool.not_eq_true', List.all_eq_true,
      List.any_eq_true, List.any_eq_false, decide_eq_true_eq, decide_eq_false_iff_not]
    refine ⟨⟨⟨⟨⟨⟨⟨?_, ?_⟩, ?_⟩, ?_⟩, ?_⟩, ?_⟩, ?_⟩, ?_⟩
    · simp only [catalogued, List.any_eq_true, decide_eq_true_eq]
      exact ⟨o, ho, same⟩
    · intro x hx
      by_cases here : x.hash = o0.hash
      · refine .inr ?_
        have gone := dead x hx here
        cases stone : x.tombstoned with
        | none => simp [Obj.active, stone] at gone
        | some at_ =>
          have le : at_ ≤ (u.objects.filterMap (·.tombstoned)).sum :=
            le_sum (List.mem_filterMap.mpr ⟨x, hx, stone⟩)
          simp only [decide_eq_true_eq]
          omega
      · exact .inl here
    · exact fun q _ => narinfoGone q
    · rw [swept.tickets]
      exact free_of_no_holds ready.noHolds _
    · exact liveOn_quiet swept.noLive _
    · exact flyingOn_quiet swept.noFlying _
    · rintro x hx ⟨alive, ref⟩
      obtain ⟨x0, hx0, same0, survives⟩ := swept.row hx
      have live := ready.toRested.refs hx0 (survives alive).1 (same0 ▸ ref)
      rw [act] at live
      cases live
    · by_cases shared : ∃ x ∈ u.objects, x.hash ≠ o0.hash ∧ w.narOf x.hash = w.narOf o0.hash
      · obtain ⟨x, hx, other, names⟩ := shared
        exact .inr ⟨x, hx, other, names⟩
      · refine .inl fun q _ => ?_
        refine (swept.nars (w.narOf o0.hash) (.inr ⟨o, ho, dead o ho same, by rw [same]⟩)
          (fun x hx names => ?_) q).2.1
        by_cases here : x.hash = o0.hash
        · exact dead x hx here
        · exact absurd ⟨x, hx, here, names⟩ shared
  · show catalogued (u.objects.filter fun x => !decide (x.hash = o0.hash)) o0.hash = false
    simp [catalogued]

/-! ## Unrooted objects -/

/-- The candidate a planner lists for a store path: the version and the
unreferenced time of its active row. -/
def candidateOf (objects : List Obj) (h : Hash) : Candidate :=
  match objects.find? fun o => o.active && decide (o.hash = h) with
  | some o => ⟨h, o.version, o.unreferencedSince.getD 0⟩
  | none => ⟨h, 0, 0⟩

omit [Placements] in
/-- The candidate for a store path names it. -/
@[simp] theorem candidateOf_hash (objects : List Obj) (h : Hash) :
    (candidateOf objects h).hash = h := by
  unfold candidateOf
  split <;> rfl

/-- The store paths with an active row outside a mark, highest rank first:
everything one plan can collect. -/
def unmarked (rank : Hash → Nat) (objects : List Obj) (marks : List Hash) : List Hash :=
  byRank rank ((objects.filter fun o => o.active && !decide (o.hash ∈ marks)).map (·.hash))

omit [Placements] in
/-- A store path is listed exactly when an active row with it is unmarked. -/
theorem mem_unmarked {rank : Hash → Nat} {objects : List Obj} {marks : List Hash} {h : Hash} :
    h ∈ unmarked rank objects marks ↔
      ∃ o ∈ objects, o.active = true ∧ o.hash ∉ marks ∧ o.hash = h := by
  simp [unmarked, mem_byRank, and_assoc]

/-- **One sweep of a ready cache collects every unrooted object, bytes
included.** For any cutoff from the bound on, a run tombstones every active
object the roots at the cutoff do not reach, clears its narinfo on every
placement, and clears its archive on every placement unless an active
object still shares the archive. The roots are unchanged. -/
theorem unrooted_swept (valid : tm.Valid) (ttl : 0 < tm.planTtl) {rank : Hash → Nat}
    (ranked : w.Ranked rank) {bound : Nat} (ready : Ready w tm bound s) {cutoff : Nat}
    (late : bound ≤ cutoff) :
    ∃ u, Star (Step w tm) s u ∧ Reachable w tm u ∧ u.roots = s.roots ∧
      ∀ o ∈ s.objects, o.active = true →
        ¬ Reach w s.objects (Roots.activeAt s.roots cutoff) o.hash →
          isActive u.objects o.hash = false ∧ (∀ p, Cleared u ⟨p, .narinfo o.hash⟩) ∧
            ((∀ x ∈ u.objects, w.narOf x.hash = w.narOf o.hash → x.active = false) →
              ∀ p, Cleared u ⟨p, .nar (w.narOf o.hash)⟩) := by
  let marks := markSet w s.objects (Roots.activeAt s.roots cutoff)
  let stamped := s.objects.map (stamp cutoff marks)
  let hashes := unmarked rank s.objects marks
  let cands := hashes.map (candidateOf stamped)
  let now := (cands.map (·.since)).sum + tm.unreferencedGrace
  have named : cands.map (·.hash) = hashes := by
    simp [cands, List.map_map, Function.comp_def]

  -- Every listed store path is still what the planner read, and past its grace.
  have eligible : ∀ c ∈ cands,
      c.eligible stamped marks = true ∧ c.aged tm.unreferencedGrace now = true := by
    intro c hc
    refine ⟨?_, ?_⟩
    · obtain ⟨h, hh, rfl⟩ := List.mem_map.mp hc
      obtain ⟨o0, ho0, act0, unmarked0, rfl⟩ := mem_unmarked.mp hh
      cases row : stamped.find? (fun o => o.active && decide (o.hash = o0.hash)) with
      | none =>
        have absent := List.find?_eq_none.mp row (stamp cutoff marks o0) (List.mem_map_of_mem ho0)
        simp [act0] at absent
      | some o =>
        have ho := List.mem_of_find?_eq_some row
        have is := List.find?_some row
        simp only [Bool.and_eq_true, decide_eq_true_eq] at is
        obtain ⟨o1, ho1, rfl⟩ := List.mem_map.mp ho
        have act1 : o1.active = true := by simpa using is.1
        have same : o1.hash = o0.hash := by simpa using is.2
        have ⟨since, stampedAt⟩ : ∃ since,
            (stamp cutoff marks o1).unreferencedSince = some since := by
          cases had : o1.unreferencedSince with
          | none => exact ⟨cutoff, stamp_unmarked_set act1 (same ▸ unmarked0) had⟩
          | some x => exact ⟨x, stamp_unmarked_kept act1 (same ▸ unmarked0) had⟩
        have cand : candidateOf stamped o0.hash =
            ⟨o0.hash, (stamp cutoff marks o1).version, since⟩ := by
          simp [candidateOf, row, stampedAt]
        rw [cand]
        simp only [Candidate.eligible, Bool.and_eq_true, Bool.not_eq_true',
          decide_eq_false_iff_not, List.any_eq_true, decide_eq_true_eq]
        exact ⟨unmarked0, _, ho, ⟨⟨is.2, is.1⟩, rfl⟩, stampedAt⟩
    · have le : c.since ≤ (cands.map (·.since)).sum := le_sum (List.mem_map_of_mem hc)
      simp only [Candidate.aged, decide_eq_true_eq]
      omega

  -- The list is closed from above: what refers to an unmarked path is unmarked.
  have closed : closedAbove w stamped (cands.map (·.hash)) = true := by
    rw [named]
    simp only [closedAbove, List.all_eq_true, Bool.or_eq_true, Bool.not_eq_true',
      decide_eq_true_eq, decide_eq_false_iff_not]
    intro o ho
    obtain ⟨o0, ho0, rfl⟩ := List.mem_map.mp ho
    cases act0 : o0.active with
    | false => exact .inl (.inl (by simp [act0]))
    | true =>
      by_cases marked : o0.hash ∈ marks
      · refine .inr fun r ref listed => ?_
        obtain ⟨o1, ho1, act1, unmarked1, rfl⟩ := mem_unmarked.mp listed
        exact unmarked1 (markSet_closed marked (by simpa using ref)
          (isActive_iff.mpr ⟨o1, ho1, rfl, act1⟩))
      · exact .inl (.inr (by
          rw [stamp_hash]
          exact mem_unmarked.mpr ⟨o0, ho0, act0, marked, rfl⟩))
  have ordered : referrersFirst w (cands.map (·.hash)) = true := by
    rw [named]
    exact referrersFirst_iff.mpr (byRank_referrersFirst ranked _)

  obtain ⟨u, runU, swept⟩ :=
    sweep_run valid ttl ready late (now := now) (candidates := cands) (orphans := [])
      eligible closed ordered (fun _ h => nomatch h)
  rw [named] at swept
  refine ⟨u, runU, swept.reach, swept.roots, fun o ho act unrooted => ?_⟩
  have listed : o.hash ∈ hashes :=
    mem_unmarked.mpr ⟨o, ho, act, fun marked => unrooted (markSet_reach marked), rfl⟩
  obtain ⟨o', ho', same, dead'⟩ := swept.image ho
  refine ⟨inactive_iff.mpr fun x hx here => ?_, swept.narinfos o.hash listed, fun dead q => ?_⟩
  · obtain ⟨x0, hx0, same0, survives⟩ := swept.row hx
    cases alive : x.active with
    | false => rfl
    | true => exact absurd ((same0.trans here) ▸ listed) (survives alive).2
  · exact swept.nars _ (.inr ⟨o', ho', dead' (.inr listed), by rw [same]⟩) dead q

/-- **Every unrooted object can be collected, bytes included**, from every
reachable state. A run reaches a ready cache: inventoried, enabled for
destruction, every subscription fresh, the mark clean from a bound on. From
there, for any cutoff from the bound on, one more run tombstones every
active object the roots at the cutoff do not reach, deletes its narinfo
from every placement, and deletes its archive from every placement unless
an active object still shares it; each cleared location is charged nothing.
Objects that refer to an unrooted object are unrooted too and go in the
same plan. -/
theorem unrooted_can_be_reclaimed (valid : tm.Valid) (ttl : 0 < tm.planTtl) {rank : Hash → Nat}
    (ranked : w.Ranked rank) (reach : Reachable w tm s) :
    ∃ bound a, Star (Step w tm) s a ∧ Ready w tm bound a ∧
      ∀ cutoff, bound ≤ cutoff →
        ∃ u, Star (Step w tm) a u ∧ Reachable w tm u ∧ u.roots = a.roots ∧
          ∀ o ∈ a.objects, o.active = true →
            ¬ Reach w a.objects (Roots.activeAt a.roots cutoff) o.hash →
              isActive u.objects o.hash = false ∧ (∀ p, Cleared u ⟨p, .narinfo o.hash⟩) ∧
                ((∀ x ∈ u.objects, w.narOf x.hash = w.narOf o.hash → x.active = false) →
                  ∀ p, Cleared u ⟨p, .nar (w.narOf o.hash)⟩) := by
  obtain ⟨bound, a, runA, ready⟩ := can_become_ready valid ttl reach
  exact ⟨bound, a, runA, ready, fun _ late => unrooted_swept valid ttl ranked ready late⟩

end Hub.Cache
