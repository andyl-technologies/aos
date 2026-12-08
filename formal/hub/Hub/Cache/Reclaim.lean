import Hub.Cache.Orphan
import Hub.Cache.Closure

/-!
# Collection can run

The logical half of collection is reachable from an inventoried cache
without any upload being settled: a marker completes a generation with the
closure `Hub.Cache.markSet` computes, a planner records a plan over it, and
an applier applies the plan. The run touches no ticket, so uploads in
progress stay in progress, and an upload on a candidate only takes that
candidate, and what it refers to, out of this apply.

## What the run needs

* **A published inventory and no attempt building.** Both are reachable
  with no operator step (`Hub.Cache.inventory_begin_reachable`,
  `Hub.Cache.publish_reachable`).
* **Destructive collection enabled.** The first sweep is acknowledged by an
  operator, once, deliberately.
* **Every subscription fresh.** A subscription whose refresh is behind
  holds collection back; this is the rule that keeps a root that has not
  been read from being collected.
* **No coverage error.** A root or a reference that is not an active object
  makes the generation unclean, and an unclean generation supports no plan.
  This is by design: the catalog and the roots disagree, and collection
  waits for an inventory or a root change to resolve it.
* **A plan the planner may record**: candidates that are unmarked, past
  their grace by the planner's clock, closed from above, and listed
  referrers first; orphans that are recorded and past theirs.
  `Hub.Cache.byRank` orders any list referrers first when references are
  acyclic apart from self-reference.

## Where the run continues

The run here ends at the apply: the candidates are tombstoned and their
deletion jobs exist. `Hub.Cache.Collect` follows it to the end from every
reachable state: the workers finish every job the apply created
(`Hub.Cache.jobs_can_succeed`), the bytes of every unrooted object are gone
from every placement (`Hub.Cache.unrooted_can_be_reclaimed`), every orphan
past its grace is reclaimed (`Hub.Cache.orphans_can_be_reclaimed`), and
every tombstone is reaped (`Hub.Cache.tombstones_can_be_reaped`).

## Theorems

* `le_sum`, `fresh_id`: an identity above every one in use is unused.
* `mark_can_complete`: a generation begun at the current epoch can be
  completed with the computed closure, whatever the catalog holds.
* `collection_can_apply`: **an apply is reachable with uploads in
  progress**, and it tombstones every candidate no upload is holding.
* `unrooted_can_be_collected`: an unrooted object with no live referrer can
  be tombstoned, whatever uploads are in progress elsewhere.
-/

namespace Hub.Cache

variable [Placements]

variable {w : World} {tm : Timing} {s : State}

omit [Placements] in
/-- A member of a list of numbers is at most their sum. -/
theorem le_sum {l : List Nat} {x : Nat} (hx : x ∈ l) : x ≤ l.sum := by
  induction l with
  | nil => cases hx
  | cons a rest ih =>
    simp only [List.sum_cons]
    rcases List.mem_cons.mp hx with rfl | later
    · omega
    · have := ih later
      omega

omit [Placements] in
/-- One more than the sum of the identities in use is not in use. -/
theorem fresh_id {l : List Nat} {x : Nat} (hx : x ∈ l) : x ≠ l.sum + 1 := by
  have := le_sum hx
  omega

/-- **A marker can always finish.** A generation that began at the current
epoch is completed by the closure `markSet` computes with the errors
`markErrors` reports: the completing transaction's validation accepts them
whatever the catalog and the roots are. -/
theorem mark_can_complete {g : MarkGen}
    (found : s.marking.find? (fun x => decide (x.id = g.id)) = some g)
    (current : g.epoch = s.epoch) :
    allowed .strict w tm s
      (.markComplete g.id (markSet w s.objects g.roots) (markErrors w s.objects g.roots)) =
        true := by
  simp [allowed, found, current, Policy.strict, markSet_valid]

/-- **An apply is reachable with uploads in progress.** From a reachable
state with a published inventory, no attempt building, destructive
collection enabled, every subscription fresh, and no coverage error at the
marker's cutoff, a marker, a planner, and an applier reach a state in which
a plan over the given candidates and orphans has been applied. The run
changes no ticket and stores nothing, and every candidate is tombstoned if
no upload holds a candidate's narinfo or archive. -/
theorem collection_can_apply (reach : Reachable w tm s) (ttl : 0 < tm.planTtl)
    (inventoried : 0 < s.inventory.generation) (idle : s.inventory.building = none)
    (enabled : s.destructive = true) (fresh : Roots.allFresh s.roots = true) {cutoff now : Nat}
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
    ∃ t, Star (AutoStep w tm) s t ∧ t.tickets = s.tickets ∧ t.store = s.store ∧
      (∃ p ∈ t.plans, p.candidates = candidates ∧ p.orphans = orphans ∧ p.applied = true) ∧
      ((∀ c ∈ candidates, holdsOn w s.tickets (.narinfo c.hash) = false ∧
          holdsOn w s.tickets (.nar (w.narOf c.hash)) = false) →
        ∀ c ∈ candidates, isActive t.objects c.hash = false) := by
  let roots := Roots.activeAt s.roots cutoff
  let marks := markSet w s.objects roots
  let mid := (s.marking.map (·.id)).sum + 1
  let pid := (s.plans.map (·.id)).sum + 1
  let gen : MarkGen := ⟨mid, s.epoch, cutoff, roots⟩
  let m : Mark := ⟨mid, s.epoch, cutoff, marks, []⟩
  let plan : Plan :=
    { id := pid, epoch := s.epoch, mark := mid, candidates := candidates, orphans := orphans,
      expires := now + tm.planTtl, applied := false, skipped := [] }
  let s1 : State := apply .strict w tm s (.markBegin mid cutoff)
  let s2 : State :=
    { s with
      marking := (s.marking ++ [gen]).filter fun x => !decide (x.id = mid)
      mark := some m
      objects := s.objects.map (stamp cutoff marks) }
  let s3 : State := { s2 with plans := s.plans ++ [plan] }
  have unusedGen : ∀ g ∈ s.marking, g.id ≠ mid := fun g hg =>
    fresh_id (List.mem_map_of_mem (f := (·.id)) hg)
  have unusedPlan : ∀ p ∈ s.plans, p.id ≠ pid := fun p hp =>
    fresh_id (List.mem_map_of_mem (f := (·.id)) hp)
  have noGen : s.marking.find? (fun g => decide (g.id = mid)) = none := by
    simp only [List.find?_eq_none, decide_eq_true_eq]
    exact unusedGen
  have noPlan : findPlan s.plans pid = none := by
    simp only [findPlan, List.find?_eq_none, decide_eq_true_eq]
    exact unusedPlan
  have found1 : s1.marking.find? (fun g => decide (g.id = mid)) = some gen := by
    show (s.marking ++ [gen]).find? _ = _
    rw [List.find?_append, noGen]
    simp [gen]
  have found3 : findPlan s3.plans pid = some plan := by
    show (s.plans ++ [plan]).find? _ = _
    rw [List.find?_append]
    simp only [findPlan] at noPlan
    rw [noPlan]
    simp [plan]
  have valid : markValid w s.objects roots marks [] = true := by
    have computed := markSet_valid w s.objects roots
    rw [clean] at computed
    exact computed
  have step1 : AutoStep w tm s s1 := by
    refine ⟨_, rfl, ?_, rfl⟩
    simp only [allowed, Bool.and_eq_true, Bool.not_eq_true', List.any_eq_false, decide_eq_true_eq]
    exact ⟨fun g hg => by simpa using unusedGen g hg, inventoried⟩
  have step2 : AutoStep w tm s1 s2 := by
    refine ⟨.markComplete mid marks [], rfl, ?_, ?_⟩
    · simp only [allowed, found1]
      simpa [Policy.strict, gen, s1, apply] using valid
    · simp only [apply, found1]
      rfl
  have step3 : AutoStep w tm s2 s3 := by
    refine ⟨.planCreate pid candidates orphans now, rfl, ?_, rfl⟩
    have all : (candidates.all fun c =>
        c.eligible s2.objects m.marks && c.aged tm.unreferencedGrace now) = true := by
      simp only [List.all_eq_true, Bool.and_eq_true]
      exact eligible
    have listed : (orphans.all fun n =>
        s2.orphans.any fun x => decide (x.nar = n) && decide (x.since + tm.orphanGrace ≤ now)) =
          true := by
      simp only [List.all_eq_true, List.any_eq_true, Bool.and_eq_true, decide_eq_true_eq]
      exact recorded
    show ((findPlan s.plans pid).isNone &&
      (decide (s.epoch = s.epoch) && m.clean &&
        (candidates.all fun c =>
          c.eligible s2.objects m.marks && c.aged tm.unreferencedGrace now) &&
        closedAbove w s2.objects (candidates.map (·.hash)) &&
        referrersFirst w (candidates.map (·.hash)) &&
        orphans.all fun n =>
          s2.orphans.any fun x =>
            decide (x.nar = n) && decide (x.since + tm.orphanGrace ≤ now))) = true
    rw [noPlan, all, listed, closed, ordered]
    simp [m, Mark.clean]
  have unclaimed : (s.claims.any fun c => decide (c.epoch = s.epoch)) = false := by
    simp only [List.any_eq_false, decide_eq_true_eq]
    exact fun c hc => Nat.ne_of_lt ((EpochInv.reach reach).claims_old c hc)
  have still : (candidates.all fun c => c.eligible s3.objects m.marks) = true := by
    simp only [List.all_eq_true]
    exact fun c hc => (eligible c hc).1
  have step4 : AutoStep w tm s3 (apply .strict w tm s3 (.gcApply pid now)) := by
    refine ⟨_, rfl, ?_, rfl⟩
    simp only [allowed, found3]
    show (s.destructive && !plan.applied && decide (now < plan.expires) &&
      decide (plan.epoch = s.epoch) && decide (m.id = plan.mark) && decide (m.epoch = s.epoch) &&
      m.clean && !(s.claims.any fun c => decide (c.epoch = s.epoch)) &&
      (!Policy.strict.scanExcludesDeletion || s.inventory.building.isNone) &&
      Roots.allFresh s.roots && decide (0 < s.inventory.generation) &&
      (candidates.all fun c => c.eligible s3.objects m.marks)) = true
    rw [enabled, unclaimed, idle, fresh, still]
    simp [plan, m, Mark.clean, inventoried, ttl]
  refine ⟨_, .tail (.tail (.tail (.single step1) step2) step3) step4, ?_, ?_, ?_, ?_⟩
  · simp only [apply, found3]
    rfl
  · simp only [apply, found3]
    rfl
  · simp only [apply, found3]
    refine ⟨_, List.mem_map_of_mem (List.mem_append_right _ (List.mem_singleton.mpr rfl)), ?_⟩
    simp [plan]
  · intro free c hc
    have whole : applied .strict w s3 plan = candidates.map (·.hash) :=
      apply_takes_whole_plan (s := s3) (p := plan) free ordered closed
    simp only [apply, found3, whole]
    cases act : isActive
      ((s.objects.map (stamp cutoff marks)).map (tombstone (candidates.map (·.hash)) now)) c.hash
    · rfl
    · obtain ⟨o', ho', hash, live⟩ := isActive_iff.mp act
      obtain ⟨o, _, rfl⟩ := List.mem_map.mp ho'
      rw [tombstone_listed (by rw [tombstone_hash] at hash; rw [hash]; exact List.mem_map_of_mem hc)]
        at live
      cases live

/-- **An unrooted object with no live referrer can be collected.** From a
state in which collection can run, an active object that the roots at the
marker's cutoff do not keep alive, and that no other active object refers
to, is tombstoned by one mark, plan, and apply, provided no upload holds its
narinfo or its archive. The planner's clock only has to have passed the
object's grace, and the planner's clock is the planner's own. Objects below
it in an unrooted closure follow the same way once it is tombstoned: an
unrooted closure is collected from the top down. -/
theorem unrooted_can_be_collected (reach : Reachable w tm s) (ttl : 0 < tm.planTtl)
    (inventoried : 0 < s.inventory.generation) (idle : s.inventory.building = none)
    (enabled : s.destructive = true) (fresh : Roots.allFresh s.roots = true) {cutoff : Nat}
    (clean : markErrors w s.objects (Roots.activeAt s.roots cutoff) = []) {o : Obj}
    (ho : o ∈ s.objects) (act : o.active = true)
    (unrooted : ¬ Reach w s.objects (Roots.activeAt s.roots cutoff) o.hash)
    (top : ∀ x ∈ s.objects, x.active = true → x.hash ≠ o.hash → o.hash ∉ w.refsOf x.hash)
    (free : holdsOn w s.tickets (.narinfo o.hash) = false ∧
      holdsOn w s.tickets (.nar (w.narOf o.hash)) = false) :
    CanReach (AutoStep w tm)
      (fun t => isActive t.objects o.hash = false ∧ t.tickets = s.tickets ∧ t.store = s.store)
      s := by
  have unmarked : o.hash ∉ markSet w s.objects (Roots.activeAt s.roots cutoff) :=
    fun marked => unrooted (markSet_reach marked)
  have ⟨since, stamped⟩ : ∃ since,
      (stamp cutoff (markSet w s.objects (Roots.activeAt s.roots cutoff)) o).unreferencedSince =
        some since := by
    cases had : o.unreferencedSince with
    | none => exact ⟨cutoff, stamp_unmarked_set act unmarked had⟩
    | some x => exact ⟨x, stamp_unmarked_kept act unmarked had⟩
  obtain ⟨t, run, tickets, store, _, collected⟩ :=
    collection_can_apply reach ttl inventoried idle enabled fresh clean (now := since + tm.unreferencedGrace)
      (candidates := [⟨o.hash,
        (stamp cutoff (markSet w s.objects (Roots.activeAt s.roots cutoff)) o).version, since⟩])
      (orphans := [])
      (by
        intro c hc
        rw [List.mem_singleton.mp hc]
        refine ⟨?_, by simp [Candidate.aged]⟩
        simp only [Candidate.eligible, Bool.and_eq_true, Bool.not_eq_true',
          decide_eq_false_iff_not, List.any_eq_true, decide_eq_true_eq]
        exact ⟨unmarked, _, List.mem_map_of_mem ho, ⟨⟨by simp, by simpa using act⟩, rfl⟩, stamped⟩)
      (by
        simp only [closedAbove, List.all_eq_true, List.mem_map, Bool.or_eq_true,
          Bool.not_eq_true', decide_eq_true_eq, decide_eq_false_iff_not]
        rintro x' ⟨x, hx, rfl⟩
        rw [stamp_active, stamp_hash]
        cases live : x.active
        · exact .inl (.inl rfl)
        · by_cases same : x.hash = o.hash
          · exact .inl (.inr (by simp [same]))
          · refine .inr fun r hr => ?_
            rintro ⟨c, hc, rfl⟩
            rw [List.mem_singleton.mp hc] at hr
            exact top x hx live same hr)
      (by simp [referrersFirst])
      (fun _ h => nomatch h)
  exact ⟨t, run, collected (by simpa using free) _ (List.mem_singleton.mpr rfl), tickets, store⟩

end Hub.Cache
