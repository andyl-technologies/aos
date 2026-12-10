import Hub.Runtime.Drain
import Hub.Job.Liveness

/-!
# Drain and repair always finish

`Hub.Runtime.Drain` proves that no step takes away a live object's last
verified copy. A guard strict enough to prove that could also be strict
enough to refuse forever. This module proves it is not: from every state
the system can reach, a repair can complete and a drain can complete,
whatever happened before, including a controller that crashed while holding
the operation.

## How a pass finishes

* **Getting the operation.** A controller that crashed leaves its claim on
  an operation row. Nothing waits for it: a worker submits a fresh
  operation for the placement and claims it (`controller_can_start`). The
  crashed controller's claim expires and is reclaimed or lapses on its own
  schedule (`Hub.Job`), and until then it can still act under its own claim
  number, which is harmless because every guard reads the state, not the
  identity of the actor. Two controllers on one placement are safe.
* **Repair.** For an object a placement lost: copy it from a placement that
  holds it, through the per-key guard, then verify it at the destination
  (`repair_finishes`). The source exists because the object is live
  (`Hub.Runtime.Drain.live_object_has_verified_copy`).
* **Drain.** For a placement the policy no longer names: repair every live
  object onto a placement that stays in service, which leaves fresh rows
  there; start the drain, which the fresh rows permit; delete the placement
  (`drain_finishes`). The drain needs a placement that stays: a surface's
  only placement cannot be drained, and the guard refuses it.

These are statements about what the protocol permits, not about scheduling:
they say no reachable state is stuck, and leave it to the controller loop
to take the steps. They also assume the steps of one pass happen within the
durability window, which is why a drain of a large surface verifies and
drains in bounded batches.

## Theorems

* `Grown.refl`, `Grown.trans`: the relation between a state and a later one
  in which only copies and evidence were added.
* `fresh_bound`: an operation number above every one in use.
* `controller_can_start`: from any state, a worker can come to own an
  operation, changing nothing else.
* `refresh_one`, `refresh_all`: an owned operation can copy and verify one
  object, and every object of a list, onto an in-service placement.
* `Inv.star`: the invariant holds after any run from a state that has it.
* `repair_finishes`: a live object can always be restored, verified, on any
  placement in service.
* `drain_finishes`: a placement the policy no longer names can always be
  drained and deleted, with every live object left verified on a placement
  that stays.
-/

namespace Hub.Runtime.Drain

variable {π κ ω : Type}

/-- A later state in which only copies and evidence were added: the same
placements, statuses, live objects, policy, and operations; every object
held is still held, and every fresh row is still fresh. -/
structure Grown (s t : State π κ ω) : Prop where
  /-- The same placements. -/
  placements : t.placements = s.placements
  /-- The same statuses. -/
  status : t.status = s.status
  /-- The same live objects. -/
  live : t.live = s.live
  /-- The same policy. -/
  desired : t.desired = s.desired
  /-- The same operations. -/
  jobs : t.jobs = s.jobs
  /-- Everything held is still held. -/
  holds : ∀ q x, x ∈ s.holds q → x ∈ t.holds q
  /-- Every fresh row is still fresh. -/
  fresh : ∀ q x, x ∈ s.fresh q → x ∈ t.fresh q

/-- A state has grown from itself. -/
theorem Grown.refl (s : State π κ ω) : Grown s s :=
  ⟨rfl, rfl, rfl, rfl, rfl, fun _ _ h => h, fun _ _ h => h⟩

/-- Growth composes. -/
theorem Grown.trans {s t u : State π κ ω} (first : Grown s t) (second : Grown t u) :
    Grown s u :=
  ⟨second.placements.trans first.placements, second.status.trans first.status,
    second.live.trans first.live, second.desired.trans first.desired,
    second.jobs.trans first.jobs, fun q x h => second.holds q x (first.holds q x h),
    fun q x h => second.fresh q x (first.fresh q x h)⟩

/-- An operation number above every one in the table. -/
def freshNumber (jobs : List (Hub.Job.Job (π × Nat) ω Unit Unit)) : Nat :=
  (jobs.map fun j => j.id.2).foldr max 0 + 1

/-- Every operation in the table has a smaller number than the fresh
one. -/
theorem fresh_bound :
    ∀ (jobs : List (Hub.Job.Job (π × Nat) ω Unit Unit)), ∀ j ∈ jobs, j.id.2 < freshNumber jobs
  | [], _, h => nomatch h
  | head :: rest, j, h => by
    have ih := fresh_bound rest
    simp only [freshNumber, List.map_cons, List.foldr_cons] at ih ⊢
    rcases List.mem_cons.mp h with rfl | old
    · omega
    · have := ih j old
      omega

section Steps

variable [DecidableEq π] [DecidableEq κ] {tm : Hub.Job.Timing}

/-- The invariant holds after any run from a state that has it. -/
theorem Inv.star (valid : tm.Valid) {s t : State π κ ω} (inv : Inv tm s)
    (run : Star (Step tm) s t) : Inv tm t :=
  Star.invariant (inv := Inv tm) (fun _ _ held step => Inv.step valid held step) run inv

/-- **A controller can always start.** From any state, whoever holds or
held other operations, a worker can submit a fresh operation for a
placement and claim it, and then owns it. Nothing else changes. -/
theorem controller_can_start (valid : tm.Valid) (s : State π κ ω) (p : π) (worker : ω) :
    ∃ t, Star (Step tm) s t ∧ (∃ operation claim, Owns t operation claim) ∧
      t.placements = s.placements ∧ t.status = s.status ∧ t.live = s.live ∧
      t.desired = s.desired ∧ t.holds = s.holds ∧ t.rows = s.rows ∧ t.fresh = s.fresh := by
  let operation : π × Nat := (p, freshNumber s.jobs.jobs)
  have unused : ∀ j ∈ s.jobs.jobs, j.id ≠ operation := fun j listed same => by
    have bound := fresh_bound s.jobs.jobs j listed
    rw [same] at bound
    exact Nat.lt_irrefl _ bound
  let row : Hub.Job.Job (π × Nat) ω Unit Unit :=
    { id := operation, payload := (), needs := [], phase := .pending, attempt := 0, claims := 0,
      finished := none, recorded := [] }
  let s₁ := apply tm s (.job (.submit operation () []))
  have step₁ : Step tm s s₁ :=
    ⟨.job (.submit operation () []), ⟨unused, fun _ h => nomatch h⟩, rfl⟩
  have listed : row ∈ s₁.jobs.jobs := List.mem_append_right _ (List.mem_singleton.mpr rfl)
  have := valid.attempts_pos
  have := valid.claims_cover
  have can : Hub.Job.claimable tm 0 row = true := by
    simp only [Hub.Job.claimable, Bool.and_true, decide_eq_true_eq, row]
    omega
  let s₂ := apply tm s₁ (.job (.claim operation worker 0))
  have step₂ : Step tm s₁ s₂ := ⟨.job (.claim operation worker 0), ⟨row, listed, rfl, can⟩, rfl⟩
  have owned : Owns s₂ operation 1 :=
    ⟨Hub.Job.claimRow tm worker 0 row, Hub.Job.mem_update_of (j := row) listed _,
      by simp [Hub.Job.claimRow, can, row], by simp [Hub.Job.claimRow, can, Hub.Job.owned, row]⟩
  exact ⟨s₂, .head step₁ (.single step₂), ⟨operation, 1, owned⟩, rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩

/-- An owned operation can copy one object onto an in-service placement and
verify it there, in two steps that only add. -/
theorem refresh_one {s : State π κ ω} {operation : π × Nat} {claim : Nat}
    (owns : Owns s operation claim) {p : π} (serving : s.status p = .inService) {k : κ}
    (source : sourced s k = true) :
    ∃ t, Star (Step tm) s t ∧ Grown s t ∧ k ∈ t.fresh p := by
  let s₁ := apply tm s (.copy p k)
  have present : s.status p ≠ .removed := fun gone => by
    rw [serving] at gone
    cases gone
  have step₁ : Step tm s s₁ := ⟨.copy p k, ⟨present, source⟩, rfl⟩
  have landed : k ∈ s₁.holds p := by simp [s₁, apply, put_apply]
  let s₂ := apply tm s₁ (.observe p operation claim k)
  have step₂ : Step tm s₁ s₂ := ⟨.observe p operation claim k, ⟨owns, serving, landed⟩, rfl⟩
  refine ⟨s₂, .head step₁ (.single step₂), ⟨rfl, rfl, rfl, rfl, rfl, fun q x h => ?_,
    fun q x h => ?_⟩, by simp [s₂, apply, put_apply]⟩
  · show x ∈ put s.holds p (add k (s.holds p)) q
    rw [put_apply]
    split
    · next same => exact mem_add.mpr (.inr (same ▸ h))
    · exact h
  · show x ∈ put s.fresh p (add k (s.fresh p)) q
    rw [put_apply]
    split
    · next same => exact mem_add.mpr (.inr (same ▸ h))
    · exact h

/-- An owned operation can copy and verify every object of a list onto an
in-service placement. -/
theorem refresh_all {operation : π × Nat} {claim : Nat} {p : π} :
    ∀ (keys : List κ) (s : State π κ ω), Owns s operation claim → s.status p = .inService →
      (∀ k ∈ keys, sourced s k = true) →
      ∃ t, Star (Step tm) s t ∧ Grown s t ∧ ∀ k ∈ keys, k ∈ t.fresh p
  | [], s, _, _, _ => ⟨s, .refl s, Grown.refl s, fun _ h => nomatch h⟩
  | k :: rest, s, owns, serving, sources => by
    obtain ⟨t, run, grown, done⟩ :=
      refresh_one (tm := tm) owns serving (sources k List.mem_cons_self)
    have owns' : Owns t operation claim := by
      unfold Owns
      rw [grown.jobs]
      exact owns
    have serving' : t.status p = .inService := by rw [grown.status]; exact serving
    have sources' : ∀ x ∈ rest, sourced t x = true := fun x h => by
      obtain ⟨q, listed, present, has⟩ := sourced_iff.mp (sources x (List.mem_cons_of_mem _ h))
      refine sourced_iff.mpr ⟨q, grown.placements ▸ listed, ?_, grown.holds q x has⟩
      rw [grown.status]
      exact present
    obtain ⟨u, run', grown', all⟩ := refresh_all rest t owns' serving' sources'
    refine ⟨u, run.trans run', grown.trans grown', fun x h => ?_⟩
    rcases List.mem_cons.mp h with rfl | old
    · exact grown'.fresh p x done
    · exact all x old

/-- **Repair always finishes.** In any state the invariant holds of, and so
in every reachable state, a live object can be restored on any placement in
service: copied from a placement that holds it and verified at the
destination. This holds whatever the previous controller was doing when it
stopped. -/
theorem repair_finishes (valid : tm.Valid) {s : State π κ ω} (inv : Inv tm s) (worker : ω)
    {p : π} (serving : s.status p = .inService) {k : κ} (lives : k ∈ s.live) :
    CanReach (Step tm)
      (fun t => k ∈ t.holds p ∧ k ∈ t.rows p ∧ k ∈ t.fresh p ∧ t.live = s.live ∧
        t.status = s.status) s := by
  obtain ⟨t₀, run₀, ⟨operation, claim, owns⟩, places, status, live, _, holds, _, _⟩ :=
    controller_can_start valid s p worker
  obtain ⟨w, listed, up, has, _⟩ := inv.kept k lives
  have source : sourced t₀ k = true := by
    refine sourced_iff.mpr ⟨w, places ▸ listed, ?_, holds ▸ has⟩
    rw [status, up]
    exact fun h => nomatch h
  have serving₀ : t₀.status p = .inService := by rw [status]; exact serving
  obtain ⟨t, run, grown, done⟩ := refresh_one (tm := tm) owns serving₀ source
  have inv' := Inv.star valid inv (run₀.trans run)
  have facts := inv'.verified p k done
  exact ⟨t, run₀.trans run, facts.1, facts.2, done, grown.live.trans live,
    grown.status.trans status⟩

/-- **Drain always finishes.** In any state the invariant holds of, a
placement that is in service and that the policy no longer names can be
drained and deleted, provided another placement stays in service: every
live object is first copied to and verified on the placement that stays,
which is what the drain's guard asks for. Afterwards the placement is
removed, the live set is what it was, and every live object is held and
recorded on the placement that stayed. -/
theorem drain_finishes (valid : tm.Valid) {s : State π κ ω} (inv : Inv tm s) (worker : ω)
    {p q : π} (serving : s.status p = .inService) (unwanted : p ∉ s.desired)
    (listed : q ∈ s.placements) (other : q ≠ p) (stays : s.status q = .inService) :
    CanReach (Step tm)
      (fun t => t.status p = .removed ∧ t.status q = .inService ∧ t.live = s.live ∧
        ∀ k ∈ t.live, k ∈ t.holds q ∧ k ∈ t.rows q) s := by
  obtain ⟨t₀, run₀, ⟨operation, claim, owns⟩, places, status, live, desired, holds, _, _⟩ :=
    controller_can_start valid s p worker
  have sources : ∀ k ∈ s.live, sourced t₀ k = true := fun k lives => by
    obtain ⟨w, there, up, has, _⟩ := inv.kept k lives
    refine sourced_iff.mpr ⟨w, places ▸ there, ?_, holds ▸ has⟩
    rw [status, up]
    exact fun h => nomatch h
  have stays₀ : t₀.status q = .inService := by rw [status]; exact stays
  obtain ⟨t₁, run₁, grown, verified⟩ := refresh_all (tm := tm) s.live t₀ owns stays₀ sources
  have inv₁ := Inv.star valid inv (run₀.trans run₁)
  have owns₁ : Owns t₁ operation claim := by
    unfold Owns
    rw [grown.jobs]
    exact owns
  have serving₁ : t₁.status p = .inService := by rw [grown.status, status]; exact serving
  have stays₁ : t₁.status q = .inService := by rw [grown.status]; exact stays₀
  have live₁ : t₁.live = s.live := grown.live.trans live
  have unwanted₁ : p ∉ t₁.desired := by rw [grown.desired, desired]; exact unwanted
  have listed₁ : q ∈ t₁.placements := by rw [grown.placements, places]; exact listed
  have guard : ∀ k ∈ t₁.live, witnessed true t₁ p k = true := fun k lives =>
    witnessed_iff.mpr ⟨q, listed₁, other, stays₁, verified k (live₁ ▸ lives)⟩
  let t₂ := apply tm t₁ (.startDrain p operation claim)
  have step₂ : Step tm t₁ t₂ :=
    ⟨.startDrain p operation claim, ⟨owns₁, serving₁, unwanted₁, guard⟩, rfl⟩
  have draining : t₂.status p = .draining := by simp [t₂, apply, put_apply]
  let t₃ := apply tm t₂ (.remove p operation claim)
  have step₃ : Step tm t₂ t₃ := ⟨.remove p operation claim, ⟨owns₁, draining⟩, rfl⟩
  refine ⟨t₃, (run₀.trans run₁).trans (.head step₂ (.single step₃)), ?_, ?_, live₁,
    fun k lives => ?_⟩
  · simp [t₃, apply, put_apply]
  · simp [t₃, t₂, apply, put_apply, other, stays₁]
  · have facts := inv₁.verified q k (verified k (live₁ ▸ lives))
    simp only [t₃, t₂, apply, put_apply, other, ite_false]
    exact facts

end Steps

end Hub.Runtime.Drain
