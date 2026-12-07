import Hub.Cache.Settle
import Hub.Cache.Stored
import Hub.Cache.Work

/-!
# A cache ready to collect

`Hub.Cache.collection_can_apply` reaches an apply from a state that is
inventoried, idle, enabled for destruction, with fresh subscriptions and a
clean mark. This module shows those hypotheses are themselves reached from
every reachable state, and names the state they hold in: `Ready`.

## The run

From any reachable state:

1. **The cache comes to rest** (`Hub.Cache.can_come_to_rest`): deletion
   drains, requests are closed, expired tickets are recovered, a stuck
   attempt is reaped, and an inventory covers what was written. No ticket
   fences anything afterwards.
2. **One more inventory is published** (`Hub.Cache.inventory_exact`). With nothing
   being written or deleted, its observation is the store, so afterwards
   every presence row is exactly what is stored (`published`), every stored
   narinfo is an active object, every tombstone's narinfo is gone from every
   placement, and every leak record has been settled.
3. **The roots are settled** (`Hub.Cache.Roots.can_settle`): stale
   subscriptions are refreshed and roots that keep nothing alive are
   dropped. Only such roots are dropped.
4. **The first sweep is acknowledged**, if it has not been: a marker
   completes a generation, a planner records an empty plan over it, and an
   operator acknowledges it (`plan_run`, `acknowledge`). This is the one
   operator step in the run, and it happens at most once in a cache's life.

## Why the mark is clean afterwards

A mark is unclean when a root, or a reference of a marked object, is not an
active object. Step 3 leaves no such root. For references: an active
object's narinfo is stored on some placement (`Stored.active`), everything
it refers to is stored beside it (`Inv.served`), and after step 2 every
stored narinfo is an active object. So every reference of an active object
is active (`Ready.refs`), and the computed closure reports no error
(`Ready.clean`).

## Theorems

* `plan_run`: a marker and a planner record a plan over the computed
  closure, and the state they leave is `planned`.
* `planned_apply_allowed`, `planned_acknowledge_allowed`: the plan can then
  be applied, or acknowledged as the first sweep.
* `Rested.refs`, `Rested.clean`, `Rested.clear`: in a rested cache every
  reference of an active object is active, the mark at any cutoff from the
  bound on is clean, and no key has been changed by a ticket.
* `can_become_ready`: **from every reachable state a run reaches a ready
  cache.**
* `planned_found`: the recorded plan is found by its identity.
* `clean_of_no_holds`, `free_of_no_holds`, `publishTickets_free`: with no
  ticket holding, no key is dirty or held, before and after a publication.
-/

namespace Hub.Cache

variable [Placements]

variable {w : World} {tm : Timing} {s : State}

/-! ## A plan over the computed closure -/

/-- The identity a marker's next generation takes: one no building
generation has. -/
def nextMark (s : State) : Nat := (s.marking.map (·.id)).sum + 1

/-- The identity a planner's next plan takes: one no plan has. -/
def nextPlan (s : State) : Nat := (s.plans.map (·.id)).sum + 1

/-- The plan a planner records over the computed closure. -/
def planOver (tm : Timing) (s : State) (now : Nat) (candidates : List Candidate)
    (orphans : List NarId) : Plan :=
  { id := nextPlan s, epoch := s.epoch, mark := nextMark s, candidates := candidates,
    orphans := orphans, expires := now + tm.planTtl, applied := false, skipped := [] }

/-- The state after a marker completes the computed closure at a cutoff and
a planner records a plan over it. -/
def planned (w : World) (tm : Timing) (s : State) (cutoff now : Nat)
    (candidates : List Candidate) (orphans : List NarId) : State :=
  { s with
    marking := (s.marking ++
      [({ id := nextMark s, epoch := s.epoch, cutoff := cutoff,
          roots := Roots.activeAt s.roots cutoff } : MarkGen)]).filter fun x =>
        !decide (x.id = nextMark s)
    mark := some
      { id := nextMark s, epoch := s.epoch, cutoff := cutoff,
        marks := markSet w s.objects (Roots.activeAt s.roots cutoff), errors := [] }
    objects := s.objects.map (stamp cutoff (markSet w s.objects (Roots.activeAt s.roots cutoff)))
    plans := s.plans ++ [planOver tm s now candidates orphans] }

/-- The recorded plan is found by its identity. -/
theorem planned_found (w : World) (tm : Timing) (s : State) (cutoff now : Nat)
    (candidates : List Candidate) (orphans : List NarId) :
    findPlan (planned w tm s cutoff now candidates orphans).plans (nextPlan s) =
      some (planOver tm s now candidates orphans) := by
  have none : s.plans.find? (fun p => decide (p.id = nextPlan s)) = none := by
    simp only [List.find?_eq_none, decide_eq_true_eq]
    exact fun p hp => fresh_id (List.mem_map_of_mem (f := (·.id)) hp)
  show (s.plans ++ [planOver tm s now candidates orphans]).find? _ = _
  rw [List.find?_append, none]
  simp [planOver]

/-- **A marker and a planner can record a plan.** From an inventoried cache
whose roots and references at the cutoff are all active objects, a marker
begins and completes a generation with the computed closure and a planner
records a plan over the given candidates and orphans, provided the
candidates are unmarked, past their grace by the planner's clock, closed
from above, and listed referrers first, and the orphans are recorded and
past theirs. No step is an operator's. -/
theorem plan_run (inventoried : 0 < s.inventory.generation) {cutoff now : Nat}
    (clean : markErrors w s.objects (Roots.activeAt s.roots cutoff) = [])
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
    Star (AutoStep w tm) s (planned w tm s cutoff now candidates orphans) := by
  let roots := Roots.activeAt s.roots cutoff
  let marks := markSet w s.objects roots
  let gen : MarkGen := ⟨nextMark s, s.epoch, cutoff, roots⟩
  let s1 : State := apply .strict w tm s (.markBegin (nextMark s) cutoff)
  let s2 : State :=
    { s with
      marking := (s.marking ++ [gen]).filter fun x => !decide (x.id = nextMark s)
      mark := some ⟨nextMark s, s.epoch, cutoff, marks, []⟩
      objects := s.objects.map (stamp cutoff marks) }
  have unusedGen : ∀ g ∈ s.marking, g.id ≠ nextMark s := fun g hg =>
    fresh_id (List.mem_map_of_mem (f := (·.id)) hg)
  have unusedPlan : ∀ p ∈ s.plans, p.id ≠ nextPlan s := fun p hp =>
    fresh_id (List.mem_map_of_mem (f := (·.id)) hp)
  have noGen : s.marking.find? (fun g => decide (g.id = nextMark s)) = none := by
    simp only [List.find?_eq_none, decide_eq_true_eq]
    exact unusedGen
  have noPlan : findPlan s.plans (nextPlan s) = none := by
    simp only [findPlan, List.find?_eq_none, decide_eq_true_eq]
    exact unusedPlan
  have found1 : s1.marking.find? (fun g => decide (g.id = nextMark s)) = some gen := by
    show (s.marking ++ [gen]).find? _ = _
    rw [List.find?_append, noGen]
    simp [gen]
  have valid : markValid w s.objects roots marks [] = true := by
    have computed := markSet_valid w s.objects roots
    rw [clean] at computed
    exact computed
  have step1 : AutoStep w tm s s1 := by
    refine ⟨_, rfl, ?_, rfl⟩
    simp only [allowed, Bool.and_eq_true, Bool.not_eq_true', List.any_eq_false, decide_eq_true_eq]
    exact ⟨fun g hg => by simpa using unusedGen g hg, inventoried⟩
  have step2 : AutoStep w tm s1 s2 := by
    refine ⟨.markComplete (nextMark s) marks [], rfl, ?_, ?_⟩
    · simp only [allowed, found1]
      simpa [Policy.strict, gen, s1, apply] using valid
    · simp only [apply, found1]
      rfl
  have step3 : AutoStep w tm s2 (planned w tm s cutoff now candidates orphans) := by
    refine ⟨.planCreate (nextPlan s) candidates orphans now, rfl, ?_, rfl⟩
    have all : (candidates.all fun c =>
        c.eligible s2.objects marks && c.aged tm.unreferencedGrace now) = true := by
      simp only [List.all_eq_true, Bool.and_eq_true]
      exact eligible
    have listed : (orphans.all fun n =>
        s2.orphans.any fun x => decide (x.nar = n) && decide (x.since + tm.orphanGrace ≤ now)) =
          true := by
      simp only [List.all_eq_true, List.any_eq_true, Bool.and_eq_true, decide_eq_true_eq]
      exact recorded
    show ((findPlan s.plans (nextPlan s)).isNone &&
      (decide (s.epoch = s.epoch) && (([] : List Hash).isEmpty) &&
        (candidates.all fun c =>
          c.eligible s2.objects marks && c.aged tm.unreferencedGrace now) &&
        closedAbove w s2.objects (candidates.map (·.hash)) &&
        referrersFirst w (candidates.map (·.hash)) &&
        orphans.all fun n =>
          s2.orphans.any fun x =>
            decide (x.nar = n) && decide (x.since + tm.orphanGrace ≤ now))) = true
    rw [noPlan, all, listed, closed, ordered]
    simp
  exact .tail (.tail (.single step1) step2) step3

/-- **The recorded plan can be applied.** In the state a marker and a planner
left, with destruction enabled, every subscription fresh, an inventory
published and none building, an applier whose clock is the planner's
applies the plan. -/
theorem planned_apply_allowed (reach : Reachable w tm s) (ttl : 0 < tm.planTtl)
    (inventoried : 0 < s.inventory.generation) (idle : s.inventory.building = none)
    (enabled : s.destructive = true) (fresh : Roots.allFresh s.roots = true) {cutoff now : Nat}
    {candidates : List Candidate} {orphans : List NarId}
    (eligible : ∀ c ∈ candidates,
      c.eligible
          (s.objects.map (stamp cutoff (markSet w s.objects (Roots.activeAt s.roots cutoff))))
          (markSet w s.objects (Roots.activeAt s.roots cutoff)) = true) :
    allowed .strict w tm (planned w tm s cutoff now candidates orphans)
      (.gcApply (nextPlan s) now) = true := by
  have unclaimed : (s.claims.any fun c => decide (c.epoch = s.epoch)) = false := by
    simp only [List.any_eq_false, decide_eq_true_eq]
    exact fun c hc => Nat.ne_of_lt ((EpochInv.reach reach).claims_old c hc)
  have still : (candidates.all fun c =>
      c.eligible
        (s.objects.map (stamp cutoff (markSet w s.objects (Roots.activeAt s.roots cutoff))))
        (markSet w s.objects (Roots.activeAt s.roots cutoff))) = true := by
    simp only [List.all_eq_true]
    exact eligible
  simp only [allowed, planned_found]
  show (s.destructive && !(planOver tm s now candidates orphans).applied &&
    decide (now < (planOver tm s now candidates orphans).expires) &&
    decide ((planOver tm s now candidates orphans).epoch = s.epoch) &&
    decide (nextMark s = (planOver tm s now candidates orphans).mark) && decide (s.epoch = s.epoch) &&
    (([] : List Hash).isEmpty) && !(s.claims.any fun c => decide (c.epoch = s.epoch)) &&
    (!Policy.strict.scanExcludesDeletion || s.inventory.building.isNone) &&
    Roots.allFresh s.roots && decide (0 < s.inventory.generation) &&
    (candidates.all fun c =>
      c.eligible
        (s.objects.map (stamp cutoff (markSet w s.objects (Roots.activeAt s.roots cutoff))))
        (markSet w s.objects (Roots.activeAt s.roots cutoff)))) = true
  rw [enabled, unclaimed, idle, fresh, still]
  simp [planOver, inventoried, ttl]

/-- **The recorded plan can be acknowledged as the first sweep.** In the
state a marker and a planner left, with destruction not yet enabled, an
operator whose clock is the planner's acknowledges the plan. -/
theorem planned_acknowledge_allowed (ttl : 0 < tm.planTtl) (disabled : s.destructive = false)
    (cutoff now : Nat) (candidates : List Candidate) (orphans : List NarId) :
    allowed .strict w tm (planned w tm s cutoff now candidates orphans)
      (.acknowledge (nextPlan s) now) = true := by
  simp only [allowed, planned_found]
  show (!(planOver tm s now candidates orphans).applied &&
    decide (now < (planOver tm s now candidates orphans).expires) &&
    decide ((planOver tm s now candidates orphans).epoch = s.epoch) && !s.destructive &&
    decide (nextMark s = (planOver tm s now candidates orphans).mark) && decide (s.epoch = s.epoch) &&
    (([] : List Hash).isEmpty)) = true
  rw [disabled]
  simp [planOver, ttl]

/-! ## Ready -/

/-- A cache at rest with a fresh inventory and settled roots: everything a
collection needs but the acknowledgement of the first sweep. -/
structure Rested (w : World) (tm : Timing) (bound : Nat) (s : State) : Prop where
  /-- The state is reachable. -/
  reach : Reachable w tm s
  /-- No ticket fences anything. -/
  noHolds : anyHolds s.tickets = false
  /-- No deletion job is unfinished. -/
  noLive : anyLive s.jobs.jobs = false
  /-- No delete request may still land. -/
  noFlying : anyFlying s.receipts = false
  /-- No inventory attempt is building. -/
  idle : s.inventory.building = none
  /-- An inventory has been published. -/
  inventoried : 0 < s.inventory.generation
  /-- Every presence row is exactly what is stored. -/
  exact : ∀ l, s.presence l = Pres.ofObserved (s.store l)
  /-- Every live subscription is fresh. -/
  fresh : Roots.allFresh s.roots = true
  /-- From the bound on, every active root is an active object. -/
  rooted : ∀ c, bound ≤ c → ∀ r ∈ Roots.activeAt s.roots c, isActive s.objects r = true
  /-- A tombstone's narinfo is stored on no placement. -/
  tombs : ∀ o ∈ s.objects, o.active = false → ∀ p, s.store ⟨p, .narinfo o.hash⟩ = none
  /-- Every stored narinfo is an active object's. -/
  narinfos : ∀ p h, s.store ⟨p, .narinfo h⟩ ≠ none → isActive s.objects h = true
  /-- No leak record is unsettled. -/
  leaks : s.leaks = []

/-- A cache in which a collection can run: rested, and enabled for
destruction. -/
structure Ready (w : World) (tm : Timing) (bound : Nat) (s : State) : Prop
    extends Rested w tm bound s where
  /-- Destructive collection is enabled. -/
  enabled : s.destructive = true

/-- With no ticket holding, no key has been changed by a ticket. -/
theorem clean_of_no_holds {tickets : List Ticket} (noHolds : anyHolds tickets = false) (k : Key) :
    dirtyOn tickets k = false :=
  clean_of_not_held fun t ht holds _ => by
    simp only [anyHolds, List.any_eq_false] at noHolds
    exact noHolds t ht holds

/-- With no ticket holding, no ticket holds a key. -/
theorem free_of_no_holds {tickets : List Ticket} (noHolds : anyHolds tickets = false) (k : Key) :
    holdsOn w tickets k = false := by
  simp only [anyHolds, List.any_eq_false] at noHolds
  simp only [holdsOn, List.any_eq_false, Bool.and_eq_true, not_and]
  exact fun t ht holds => absurd holds (noHolds t ht)

/-- In a rested cache no key has been changed by a ticket. -/
theorem Rested.clear {bound : Nat} (ready : Rested w tm bound s) (k : Key) :
    dirtyOn s.tickets k = false :=
  clean_of_no_holds ready.noHolds k

/-- **In a rested cache every reference of an active object is active.** The
object's narinfo is stored on some placement, what it refers to is stored
beside it, and every stored narinfo is an active object's. -/
theorem Rested.refs {bound : Nat} (ready : Rested w tm bound s) {o : Obj} (ho : o ∈ s.objects)
    (act : o.active = true) {r : Hash} (ref : r ∈ w.refsOf o.hash) :
    isActive s.objects r = true := by
  by_cases self : r = o.hash
  · exact isActive_iff.mpr ⟨o, ho, self.symm, act⟩
  · obtain ⟨p, stored⟩ := (Stored.reach ready.reach).active o ho act
    exact ready.narinfos p r
      ((Inv.reach ready.reach).served p o.hash stored _ (ref_mem_needs ref self))

/-- **In a rested cache the mark is clean** at every cutoff from the bound
on: the computed closure reports no coverage error. -/
theorem Rested.clean {bound : Nat} (ready : Rested w tm bound s) {cutoff : Nat}
    (late : bound ≤ cutoff) : markErrors w s.objects (Roots.activeAt s.roots cutoff) = [] := by
  refine markErrors_nil (ready.rooted cutoff late) fun h reach r ref => ?_
  obtain ⟨o, ho, rfl, act⟩ := isActive_iff.mp reach.active
  exact ready.refs ho act ref

/-- A publication covers nothing and holds nothing when no ticket held. -/
theorem publishTickets_free {tickets : List Ticket} (noHolds : anyHolds tickets = false)
    (attempt generation : Nat) : anyHolds (publishTickets attempt generation tickets) = false := by
  simp only [anyHolds, List.any_eq_false] at noHolds ⊢
  intro t' ht'
  obtain ⟨t, ht, rfl⟩ := List.mem_map.mp ht'
  have free := noHolds t ht
  unfold Ticket.coverRow
  split
  · next covers =>
    simp only [Ticket.coverable] at covers
    cases hp : t.phase <;> simp [hp, Ticket.holds, Ticket.active, Ticket.uncovered] at covers free
  · exact free

/-- **From every reachable state a run reaches a ready cache.** The cache
comes to rest, publishes an inventory of what is stored, has its roots
settled, and, if the first sweep was never acknowledged, has it
acknowledged. -/
theorem can_become_ready (valid : tm.Valid) (ttl : 0 < tm.planTtl) (reach : Reachable w tm s) :
    ∃ bound t, Star (Step w tm) s t ∧ Ready w tm bound t := by
  -- The cache comes to rest.
  obtain ⟨a, runA, noHolds, noLive, noFlying, idle, _⟩ := can_come_to_rest valid reach
  have reachA : Reachable w tm a := Star.trans reach runA
  -- One more inventory, whose observation is the store.
  have runB := inventory_exact (w := w) valid.lease_pos noLive noFlying idle
  have reachB : Reachable w tm (published w tm a) := Star.trans reachA runB
  have invA := Inv.reach reachA
  have freeB : anyHolds (published w tm a).tickets = false :=
    publishTickets_free noHolds _ _
  have narinfosB : ∀ p h, (published w tm a).store ⟨p, .narinfo h⟩ ≠ none →
      isActive (published w tm a).objects h = true := by
    intro p h stored
    have seen : observed a.store h = true := by
      simp only [observed, List.any_eq_true]
      exact ⟨p, Placement.mem_all p, Option.isSome_iff_ne_none.mpr stored⟩
    rcases invA.accounted p h stored with listed | dirty
    · simp only [catalogued, List.any_eq_true, decide_eq_true_eq] at listed
      obtain ⟨o, ho, rfl⟩ := listed
      refine isActive_iff.mpr ⟨revive a.store o,
        List.mem_append_left _ (List.mem_map_of_mem ho), by simp, ?_⟩
      cases act : o.active
      · have row : revive a.store o =
            { o with tombstoned := none, version := o.version + 1, unreferencedSince := none } := by
          simp [revive, act, seen]
        rw [row]
        rfl
      · rw [revive_active act]
        exact act
    · rw [clean_of_no_holds noHolds] at dirty
      cases dirty
  have tombsB : ∀ o ∈ (published w tm a).objects, o.active = false →
      ∀ p, (published w tm a).store ⟨p, .narinfo o.hash⟩ = none := by
    intro o ho dead p
    have missing := publish_decides_tombstones ho dead p
    cases stored : a.store ⟨p, .narinfo o.hash⟩ with
    | none => exact stored
    | some i => simp [publishPresence, stored, Pres.ofObserved] at missing
  have leaksB : (published w tm a).leaks = [] := by
    show a.leaks.filter _ = []
    simp only [List.filter_eq_nil_iff]
    intro x _
    exact Bool.eq_false_iff.mp (clean_of_no_holds freeB x.job.loc.key)
  -- The roots are settled.
  obtain ⟨roots, epoch, bound, rootRun, fresh, rooted, _⟩ :=
    Roots.can_settle (tm := tm) valid.refresh_pos (isActive (published w tm a).objects)
      (roots_distinct reachB) (published w tm a).epoch
  let c : State := { published w tm a with roots := roots, epoch := epoch }
  have runC : Star (Step w tm) (published w tm a) c := roots_run rootRun (published w tm a)
  have reachC : Reachable w tm c := Star.trans reachB runC
  have inventoriedC : 0 < c.inventory.generation := Nat.succ_pos _
  have rested : Rested w tm bound c :=
    { reach := reachC, noHolds := freeB, noLive := noLive, noFlying := noFlying, idle := rfl,
      inventoried := inventoriedC, exact := fun _ => rfl, fresh := fresh, rooted := rooted,
      tombs := tombsB, narinfos := narinfosB, leaks := leaksB }
  by_cases enabled : c.destructive = true
  · exact ⟨bound, c, (runA.trans runB).trans runC, { rested with enabled := enabled }⟩
  · -- The first sweep is acknowledged: a marker, a planner, and an operator.
    have disabled : c.destructive = false := by simpa using enabled
    have runD : Star (AutoStep w tm) c (planned w tm c bound 0 [] []) :=
      plan_run inventoriedC (rested.clean (Nat.le_refl _)) (fun _ h => nomatch h)
        (by simp [closedAbove]) rfl (fun _ h => nomatch h)
    have reachD : Reachable w tm (planned w tm c bound 0 [] []) :=
      Star.trans reachC (auto_run runD)
    have step : Step w tm (planned w tm c bound 0 [] [])
        (apply .strict w tm (planned w tm c bound 0 [] []) (.acknowledge (nextPlan c) 0)) :=
      ⟨_, planned_acknowledge_allowed ttl disabled bound 0 [] [], rfl⟩
    refine ⟨bound, _, (((runA.trans runB).trans runC).trans (auto_run runD)).tail step,
      { reach := .tail reachD step, noHolds := freeB, noLive := noLive, noFlying := noFlying,
        idle := rfl, inventoried := inventoriedC, exact := fun _ => rfl, fresh := fresh,
        rooted := fun cut late r hr => ?_, tombs := fun o ho dead p => ?_,
        narinfos := fun p h stored => ?_, leaks := leaksB, enabled := rfl }⟩
    · show isActive (c.objects.map (stamp bound _)) r = true
      rw [isActive_stamp]
      exact rooted cut late r hr
    · obtain ⟨o0, ho0, rfl⟩ := List.mem_map.mp (show o ∈ c.objects.map (stamp bound _) from ho)
      rw [stamp_hash]
      exact tombsB o0 ho0 (by simpa using dead) p
    · show isActive (c.objects.map (stamp bound _)) h = true
      rw [isActive_stamp]
      exact narinfosB p h stored

end Hub.Cache
