import Hub.Runtime.Result
import Hub.Runtime.Loops
import Hub.Runtime.Placement
import Hub.Runtime.EdgeCache

/-!
# Every runtime record has an exit

The safety theorems of this area say what never happens. This module says
what can always still happen: no storage call, claimed execution, scan, or
staged generation is left in a state it cannot leave. Each theorem has the
form "from this state some run reaches that state". None assumes fairness
or promises a schedule; each rules out a stuck state.

The exits proved beside their protocols are:

* `Hub.Runtime.Startup.can_serve`: startup in every admissible mode reaches
  serving.
* `Hub.Runtime.Mutation.can_settle`: a mutation whose reply was lost can
  always be settled and then answered from its receipt.
* `Hub.Runtime.Ingress.nonces_can_be_forgotten`,
  `Hub.Runtime.Egress.rows_can_be_forgotten`: nonce tables can always be
  emptied.

## Theorems

* `Result.can_reissue`: unfinished storage work can always be given a fresh
  plan against the current fences, whatever happened to the last one.
* `Result.can_complete`: unfinished storage work can always be completed.
* `Loops.applyJob_table`: a job step changes the table exactly as the job
  protocol says.
* `Loops.execution_can_finish`: a claimed execution reaches a terminal
  state without its owner: another worker reclaims and completes it, or a
  reaper records it dead when no claims remain.
* `Placement.lift`: a run of the scan operations' job table is a run of
  the placement system.
* `Placement.auto_run`: a run without an operator is a run.
* `Placement.scan_can_finish`: a claimed scan operation reaches a terminal
  state without its owner.
* `Placement.drained_can_be_removed`: a draining placement whose live
  objects are all verified elsewhere can be removed.
* `EdgeCache.adoptAll_run`, `EdgeCache.adoptAll_view`: every edge can adopt
  the announced generation.
* `EdgeCache.change_can_commit`: a change to any resource that is not
  immutable can always be committed, whether or not a generation is already
  announced.
-/

namespace Hub.Runtime

/-! ## Storage work -/

namespace Result

variable {ι κ ν : Type} [DecidableEq ι] [DecidableEq κ] {cfg : Config}

/-- **A call that timed out can always be reissued.** Unfinished work can
be given a fresh plan issued against the current fences and the committed
cursor, whatever became of the previous plan and however the fences have
moved. -/
theorem can_reissue {s : State ι κ ν} (unfinished : s.complete = false) :
    CanReach (Step cfg)
      (fun t => ∃ i, t.issued = some i ∧ i.fence = t.current ∧ i.cursor = t.cursor) s :=
  .after ⟨.issue 0, unfinished, rfl⟩ (.now ⟨_, rfl, rfl, rfl⟩)

/-- Unfinished storage work can always be completed: native reissues from
current state and an executor returns the remaining targets. -/
theorem can_complete (valid : cfg.Valid) {s : State ι κ ν} (inv : Inv s)
    (unfinished : s.complete = false) (observe : κ → ν) :
    CanReach (Step cfg) (fun t => t.complete = true) s := by
  have short : s.cursor < s.targets.length := by
    have whole := inv.whole
    rw [unfinished] at whole
    have differs : s.cursor ≠ s.targets.length := of_decide_eq_false whole.symm
    have := inv.within
    omega
  let r : Result ι κ ν :=
    { planId := s.nextPlan, placement := s.current.placement
      placementVersion := s.current.placementVersion, binding := s.current.binding
      bindingVersion := s.current.bindingVersion, snapshot := s.current.snapshot
      start := s.cursor
      items := page observe s.targets s.cursor (s.targets.length - s.cursor)
      next := s.targets.length, bytes := 0 }
  have alive := valid.lifetime_pos
  have accepted : Allowed cfg (apply cfg s (.issue 0)) (.deliver 0 r) :=
    ⟨⟨rfl, rfl, rfl, rfl, rfl, rfl⟩, rfl, rfl, by simp only [Nat.zero_add]; exact alive,
      ⟨rfl, short, Nat.le_refl _, page_wellformed _ _ _ _⟩, Nat.zero_le _⟩
  refine .after ⟨.issue 0, unfinished, rfl⟩ (.after ⟨.deliver 0 r, accepted, rfl⟩ (.now ?_))
  simp [apply, r]

end Result

/-! ## Claimed executions -/

namespace Loops

open Hub.Job (Job)

variable {ι ω ρ β σ : Type} [DecidableEq ι] {tm : Hub.Job.Timing} {body : β → σ → σ}

/-- A job step changes the table exactly as the job protocol says. -/
theorem applyJob_table (s : State ι ω ρ β σ) (e : Hub.Job.Event ι ω ρ β) :
    (applyJob tm body s e).table = Hub.Job.apply tm s.table e := by
  cases e with
  | complete id claim result now =>
    simp only [applyJob]
    split <;> rfl
  | _ => rfl

/-- **A claimed execution reaches a terminal state without its owner.** If
claims remain, any worker whose clock reaches the expiry reclaims the row
and completes it; if none remain, a reaper records it dead. A loop
iteration or queue execution whose process was stopped is never left
running forever. -/
theorem execution_can_finish {s : State ι ω ρ β σ} {j : Job ι ω ρ β} (hj : j ∈ s.table.jobs)
    {owner : ω} {expires : Nat} (isClaimed : j.phase = .claimed owner expires) (worker : ω)
    (result : ρ) :
    CanReach (Step tm body)
      (fun t => ∃ j' ∈ t.table.jobs, j'.id = j.id ∧ j'.phase.terminal = true) s := by
  by_cases left : j.claims < tm.maxClaims
  · have can : Hub.Job.claimable tm expires j = true := by
      simp [Hub.Job.claimable, isClaimed, left]
    have id₁ : (Hub.Job.claimRow tm worker expires j).id = j.id := by
      simp [Hub.Job.claimRow, can]
    have own₁ : Hub.Job.owned (j.claims + 1) (Hub.Job.claimRow tm worker expires j) = true := by
      simp [Hub.Job.claimRow, can, Hub.Job.owned]
    let s₁ := apply tm body s (.job (.claim j.id worker expires))
    have in₁ : Hub.Job.claimRow tm worker expires j ∈ s₁.table.jobs :=
      Hub.Job.mem_update_of hj _
    let s₂ := apply tm body s₁ (.job (.complete j.id (j.claims + 1) result expires))
    have table₂ : s₂.table =
        Hub.Job.apply tm s₁.table (.complete j.id (j.claims + 1) result expires) :=
      applyJob_table s₁ _
    have step₁ : Step tm body s s₁ := ⟨.job (.claim j.id worker expires), ⟨j, hj, rfl, can⟩, rfl⟩
    have step₂ : Step tm body s₁ s₂ :=
      ⟨.job (.complete j.id (j.claims + 1) result expires), ⟨_, in₁, id₁, own₁⟩, rfl⟩
    refine .after step₁ (.after step₂ (.now
      ⟨Hub.Job.completeRow (j.claims + 1) result expires (Hub.Job.claimRow tm worker expires j),
        ?_, ?_, ?_⟩))
    · rw [table₂]
      exact id₁ ▸ Hub.Job.mem_update_of in₁ (Hub.Job.completeRow (j.claims + 1) result expires)
    · simp [Hub.Job.completeRow, own₁, id₁]
    · simp [Hub.Job.completeRow, own₁, Hub.Job.Phase.terminal]
  · have out : Hub.Job.lapsedOut tm expires j = true := by
      simp only [Hub.Job.lapsedOut, isClaimed, Bool.and_eq_true, decide_eq_true_eq]
      exact ⟨Nat.le_refl _, Nat.le_of_not_lt left⟩
    refine .after ⟨.job (.lapse j.id expires), ⟨j, hj, rfl, out⟩, rfl⟩
      (.now ⟨Hub.Job.lapseRow tm expires j, Hub.Job.mem_update_of hj _, ?_, ?_⟩)
    · simp [Hub.Job.lapseRow, out]
    · simp [Hub.Job.lapseRow, out, Hub.Job.Phase.terminal]

end Loops

/-! ## Placement scans and drains -/

namespace Placement

variable {π κ ω : Type} [DecidableEq π] [DecidableEq κ] {tm : Hub.Job.Timing}

/-- A run of the scan operations' job table is a run of the placement
system that changes nothing else. -/
theorem lift (s : State π κ ω) {table : Hub.Job.State (π × Nat) ω Unit Unit}
    (run : Star (Hub.Job.Step tm) s.scans table) : Star (Step tm) s { s with scans := table } := by
  induction run with
  | refl => exact .refl _
  | tail _ step ih =>
    obtain ⟨e, allowed, rfl⟩ := step
    exact .tail ih ⟨.scan e, allowed, rfl⟩

/-- A run without the operator is a run. -/
theorem auto_run {a b : Hub.Job.State (π × Nat) ω Unit Unit}
    (run : Star (Hub.Job.AutoStep tm) a b) : Star (Hub.Job.Step tm) a b := by
  induction run with
  | refl => exact .refl _
  | tail _ step ih => exact .tail ih step.step

/-- **A claimed scan reaches a terminal state without its owner.** A scan
operation whose replica crashed or was stopped is reclaimed by another
replica once its claim has expired by that replica's clock, or recorded
dead when it has no claims left. Nothing else about the placements
changes on the way. -/
theorem scan_can_finish {s : State π κ ω} {j : Hub.Job.Job (π × Nat) ω Unit Unit}
    (hj : j ∈ s.scans.jobs) {owner : ω} {expires : Nat}
    (isClaimed : j.phase = .claimed owner expires) (worker : ω) :
    CanReach (Step tm)
      (fun t => (∃ j' ∈ t.scans.jobs, j'.id = j.id ∧ j'.phase.terminal = true) ∧
        t.status = s.status ∧ t.store = s.store ∧ t.evidence = s.evidence) s := by
  obtain ⟨table, run, done⟩ := Hub.Job.claimed_can_exit (tm := tm) hj isClaimed worker ()
  exact ⟨{ s with scans := table }, lift s (auto_run run), done, rfl, rfl, rfl⟩

/-- A draining placement whose live objects are all verified on other
placements in service can be removed: drain has an exit, and taking it
loses nothing (`Hub.Runtime.Placement.last_copy_kept`). -/
theorem drained_can_be_removed {s : State π κ ω} {p : π} (draining : s.status p = .draining)
    (elsewhere : ∀ x ∈ s.live, heldElsewhere s p x = true) :
    CanReach (Step tm) (fun t => t.status p = .removed) s :=
  .after ⟨.remove p, ⟨draining, elsewhere⟩, rfl⟩ (.now (by simp [apply, put]))

end Placement

/-! ## A staged generation -/

namespace EdgeCache

variable {ι ε : Type} [DecidableEq ι] [DecidableEq ε]

/-- The state after each listed edge adopts the announced generation. -/
def adoptAll (s : State ι ε) : List ε → State ι ε
  | [] => s
  | e :: rest => adoptAll (apply s (.adopt e)) rest

/-- Adopting changes only the views: listed edges look under the announced
generation, and every other edge looks where it did. -/
theorem adoptAll_view :
    ∀ (l : List ε) (s : State ι ε),
      (adoptAll s l).announced = s.announced ∧ (adoptAll s l).effective = s.effective ∧
        (adoptAll s l).site = s.site ∧ (adoptAll s l).edges = s.edges ∧
        ∀ e, (adoptAll s l).view e = if e ∈ l then s.announced else s.view e
  | [], s => ⟨rfl, rfl, rfl, rfl, fun e => by simp [adoptAll]⟩
  | head :: rest, s => by
    obtain ⟨announced, effective, site, edges, view⟩ := adoptAll_view rest (apply s (.adopt head))
    refine ⟨announced, effective, site, edges, fun e => ?_⟩
    show (adoptAll (apply s (.adopt head)) rest).view e = _
    rw [view e]
    by_cases later : e ∈ rest
    · simp [later, apply]
    · by_cases same : e = head <;> simp [later, same, apply]

/-- Every listed edge can adopt, one at a time. -/
theorem adoptAll_run :
    ∀ (l : List ε) (s : State ι ε), (∀ e ∈ l, e ∈ s.edges) → Star Step s (adoptAll s l)
  | [], s, _ => .refl s
  | head :: rest, _, known =>
    Star.head ⟨.adopt head, known head List.mem_cons_self, rfl⟩
      (adoptAll_run rest _ fun e mem => known e (List.mem_cons_of_mem _ mem))

/-- **A change can always be committed.** From any reachable state, the
origin can announce a generation if none is pending, every edge can adopt
it, and the change to a resource that is not published as immutable then
commits. A visibility change is never blocked by the cache, and a staged
generation is never left pending forever. -/
theorem change_can_commit {s : State ι ε} (inv : Inv s) (r : Resource ι)
    (mutable : ∀ p, s.site r = some p → p.immutable = false) (to : Option (Published ι)) :
    CanReach Step (fun t => t.site r = to) s := by
  have staged : ∀ u : State ι ε, u.effective < u.announced →
      (∀ p, u.site r = some p → p.immutable = false) →
      CanReach Step (fun t => t.site r = to) u := by
    intro u pending free
    obtain ⟨announced, effective, site, edges, view⟩ := adoptAll_view u.edges u
    refine .extend (adoptAll_run u.edges u fun _ mem => mem)
      (.after ⟨.change r to, ⟨?_, fun e mem => ?_, ?_⟩, rfl⟩ (.now (by simp [apply])))
    · rw [effective, announced]
      exact pending
    · rw [edges] at mem
      rw [view, announced]
      simp [mem]
    · rw [site]
      exact free
  by_cases pending : s.effective < s.announced
  · exact staged s pending mutable
  · have level : s.announced = s.effective := by
      have := inv.ordered
      omega
    refine .after ⟨.announce, level, rfl⟩ (staged _ ?_ mutable)
    simp only [apply]
    omega

end EdgeCache

end Hub.Runtime
