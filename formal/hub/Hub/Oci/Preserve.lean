import Hub.Oci.Invariant

/-!
# The OCI registry: the invariant under roots, runs, and deletion

`Hub.Oci.Invariant` states the invariant and proves it of the pushers'
steps. This module proves it of every other step and concludes that it holds
in every reachable state.

The steps that matter most:

* `Inv.applied`. An apply tombstones exactly its candidates, and its
  transaction has just checked each of them: no root, no manifest outside the
  run naming it. So every tombstoned row is unrooted and is named only by
  tombstoned rows. Nothing is deleted yet, so every object is still there.
* `Inv.dispatch`. Recording a delete request moves one row to `deleting`.
  Every manifest naming it is already `deleting`, so the rows that are not
  `deleting` stay closed under edges. The request concerns only that row's
  key, and no claim can exist on a catalogued digest, so no kept object and
  no object a pusher has written is put at risk.
* `Inv.providerDelete`. A delete request removes an object only at the
  upload version it names, and every kept object is at a newer version than
  every request for its key.
* `Inv.finalize`. Rows that are `deleting` are removed and tombstoned rows
  become active. What remains is exactly the rows that were not `deleting`,
  which were closed under edges and present.

## Theorems

* `set_cases`: what a lookup in the runs returns after one run is replaced.
* `LockInv.replace`, `StoreInv.replace`: replacing one run preserves the two
  parts that mention runs, under the stated conditions.
* `setPhase_issued`: moving an action to a phase names no new version.
* `parentsAll_test`: what a scan of the manifests naming a digest
  establishes for one of them.
* `collectable_iff`, `guard_apply`, `guard_dispatch`: what the guards of the
  apply and dispatch steps establish.
* `apply_apply`, `apply_dispatch`: the state after each of those steps.
* `tombstoneIn_in`, `tombstoneIn_out`: what applying does to a candidate row
  and to any other row.
* `delete_sub`: a provider delete leaves only objects that were there.
* `settle_some`, `settle_keeps`: which rows finalization keeps.
* `Inv.aborted`, `Inv.setPhase`, `Inv.frame`: the invariant survives a run
  leaving `planned`, an action changing phase, and a step that changes only
  the fence.
* `Inv.addRoot`, `Inv.dropRoot`, `Inv.plan`, `Inv.planBlocked`, `Inv.applied`,
  `Inv.abort`, `Inv.expire`, `Inv.dispatch`, `Inv.providerDelete`,
  `Inv.confirm`, `Inv.giveUp`, `Inv.repair`, `Inv.finalize`: each step
  preserves the invariant.
* `Inv.step`, `Inv.reach`, `Inv.reachable`: the invariant holds in every
  reachable state.
-/

namespace Hub.Oci

variable {s : State}

/-! ## Replacing one run -/

/-- A lookup after one run is replaced finds the replacement or an untouched
run. -/
theorem set_cases {runs : Map Nat Run} {r r' : Nat} {new run : Run}
    (h : (runs.set r new) r' = some run) :
    (r' = r ∧ run = new) ∨ (r' ≠ r ∧ runs r' = some run) := by
  by_cases same : r' = r
  · exact .inl ⟨same, by simpa [Map.set, same] using h.symm⟩
  · exact .inr ⟨same, by simpa [Map.set, same] using h⟩

/-- `LockInv` survives replacing run `r`, provided the replacement is
applying if `r` was, and is applying only if `r` holds the lock. -/
theorem LockInv.replace (h : LockInv s) {t : State} {r : Nat} {new : Run}
    (runs : t.runs = s.runs.set r new) (lock : t.lock = s.lock)
    (keeps : ∀ old, s.runs r = some old → old.phase = .applying → new.phase = .applying)
    (owns : new.phase = .applying → s.lock = some r) : LockInv t where
  locked := by
    intro r' hl
    rw [lock] at hl
    obtain ⟨run, hr, applying⟩ := h.locked r' hl
    rw [runs]
    by_cases same : r' = r
    · subst same
      exact ⟨new, by simp [Map.set], keeps run hr applying⟩
    · exact ⟨run, by simpa [Map.set, same] using hr, applying⟩
  applying := by
    intro r' run hr applying
    rw [runs] at hr
    rw [lock]
    rcases set_cases hr with ⟨rfl, rfl⟩ | ⟨_, old⟩
    · exact owns applying
    · exact h.applying r' run old applying

/-- `StoreInv` survives replacing run `r` by one whose actions all name
issued versions. -/
theorem StoreInv.replace (h : StoreInv s) {t : State} {r : Nat} {new : Run}
    (blobs : t.blobs = s.blobs) (store : t.store = s.store) (intents : t.intents = s.intents)
    (next : t.nextVersion = s.nextVersion) (claims : t.claims = s.claims)
    (runs : t.runs = s.runs.set r new)
    (actions : ∀ a ∈ new.actions, a.version < s.nextVersion) : StoreInv t := by
  refine h.runs blobs store intents next claims ?_
  intro r' run a hr ha
  rw [runs] at hr
  rcases set_cases hr with ⟨_, rfl⟩ | ⟨_, old⟩
  · exact actions a ha
  · exact h.actions_issued r' run a old ha

/-- Moving one action of a run to another phase introduces no new version. -/
theorem setPhase_issued (h : StoreInv s) {r i : Nat} {run : Run} {a : Action}
    (hr : s.runs r = some run) (ha : run.actions[i]? = some a) (phase : ActionPhase) :
    ∀ b ∈ (run.setPhase i a phase).actions, b.version < s.nextVersion := by
  intro b hb
  rcases List.mem_or_eq_of_mem_set hb with old | rfl
  · exact h.actions_issued r run b hr old
  · exact h.actions_issued r run a hr (List.mem_of_getElem? ha)

/-! ## Roots -/

/-- Adding a root preserves the invariant. -/
theorem Inv.addRoot (inv : Inv s) {kind : RootKind} {source d : Nat}
    (ok : guard s (.addRoot kind source d) = true) :
    Inv (apply s (.addRoot kind source d)) := by
  simp only [guard, Bool.and_eq_true, State.unlocked_iff] at ok
  obtain ⟨⟨free, _⟩, _⟩ := ok
  have children : ∀ d' row, (clearStamp d d' row).children = row.children := by
    intro d' row; unfold clearStamp; split <;> rfl
  have placed : ∀ d' row, (clearStamp d d' row).placed = row.placed := by
    intro d' row; unfold clearStamp; split <;> rfl
  have life : ∀ d' row, (clearStamp d d' row).lifecycle = row.lifecycle := by
    intro d' row; unfold clearStamp; split <;> rfl
  refine ⟨inv.lock.frame rfl rfl, ?_, ?_, ?_⟩
  · refine inv.tomb.rewrite (f := clearStamp d) (fun _ => rfl) children life ?_ rfl rfl
    intro root hr
    rcases List.mem_cons.mp hr with rfl | old
    · exact .inr fun row hb => inv.tomb.all_active free hb
    · exact .inl old
  · exact inv.store.rewrite (f := clearStamp d) (fun _ => rfl) placed
      (fun d' row _ => by rw [life]; exact id) rfl rfl rfl rfl inv.store.actions_issued
  · refine ⟨?_, ?_⟩
    · intro d' row hb isRooted
      obtain ⟨before, hs, rfl⟩ := map_some (f := clearStamp d) hb
      unfold clearStamp
      split
      · rfl
      · next ne =>
        refine inv.grace.rooted_unstamped d' before hs ?_
        have : rooted (⟨kind, source, d⟩ :: s.roots) d' = true := isRooted
        simpa [rooted, Ne.symm ne] using this
    · intro d' row hb unrooted
      obtain ⟨before, hs, rfl⟩ := map_some (f := clearStamp d) hb
      have both : rooted (⟨kind, source, d⟩ :: s.roots) d' = false := unrooted
      simp only [rooted, List.any_cons, Bool.or_eq_false_iff, beq_eq_false_iff_ne] at both
      have ne : ¬ d' = d := fun eq => both.1 eq.symm
      unfold clearStamp
      simp only [ne, ite_false]
      exact inv.grace.unrooted_stamped d' before hs (by simpa [rooted] using both.2)

/-- Removing a root preserves the invariant. -/
theorem Inv.dropRoot (inv : Inv s) (kind : RootKind) (source d now : Nat) :
    Inv (apply s (.dropRoot kind source d now)) := by
  let after := s.roots.filter fun root => root != ⟨kind, source, d⟩
  have sub : ∀ root ∈ after, root ∈ s.roots := fun root hr => (List.mem_filter.mp hr).1
  have children : ∀ d' row,
      (stampAt d now (rooted after d) d' row).children = row.children := by
    intro d' row; unfold stampAt; split <;> rfl
  have placed : ∀ d' row, (stampAt d now (rooted after d) d' row).placed = row.placed := by
    intro d' row; unfold stampAt; split <;> rfl
  have life : ∀ d' row,
      (stampAt d now (rooted after d) d' row).lifecycle = row.lifecycle := by
    intro d' row; unfold stampAt; split <;> rfl
  refine ⟨inv.lock.frame rfl rfl, ?_, ?_, ?_⟩
  · exact inv.tomb.rewrite (f := stampAt d now (rooted after d)) (fun _ => rfl) children life
      (fun root hr => .inl (sub root hr)) rfl rfl
  · exact inv.store.rewrite (f := stampAt d now (rooted after d)) (fun _ => rfl) placed
      (fun d' row _ => by rw [life]; exact id) rfl rfl rfl rfl inv.store.actions_issued
  · refine ⟨?_, ?_⟩
    · intro d' row hb isRooted
      obtain ⟨before, hs, rfl⟩ := map_some (f := stampAt d now (rooted after d)) hb
      have isRooted : rooted after d' = true := isRooted
      have was : rooted s.roots d' = true := by
        obtain ⟨root, hr, eq⟩ := rooted_iff.mp isRooted
        exact rooted_iff.mpr ⟨root, sub root hr, eq⟩
      unfold stampAt
      split
      · next cond =>
        rw [cond.1, cond.2] at isRooted
        cases isRooted
      · exact inv.grace.rooted_unstamped d' before hs was
    · intro d' row hb unrooted
      obtain ⟨before, hs, rfl⟩ := map_some (f := stampAt d now (rooted after d)) hb
      have unrooted : rooted after d' = false := unrooted
      unfold stampAt
      split
      · simp [Blob.stamp]
      · next cond =>
        have ne : d' ≠ d := fun eq => cond ⟨eq, eq ▸ unrooted⟩
        refine inv.grace.unrooted_stamped d' before hs ?_
        cases was : rooted s.roots d' with
        | false => rfl
        | true =>
          obtain ⟨root, hr, eq⟩ := rooted_iff.mp was
          have kept : root ∈ after := by
            refine List.mem_filter.mpr ⟨hr, ?_⟩
            have : root ≠ ⟨kind, source, d⟩ := fun same => ne (by rw [← eq, same])
            simpa using this
          rw [rooted_iff.mpr ⟨root, kept, eq⟩] at unrooted
          cases unrooted

/-! ## Planning and aborting -/

/-- Storing a plan preserves the invariant. -/
theorem Inv.plan (inv : Inv s) {r captured : Nat} {candidates : List Nat}
    {targets : List (Nat × Nat × Nat)} {retire : Bool} {expires : Nat}
    (ok : guard s (.plan r captured candidates targets retire expires) = true) :
    Inv (apply s (.plan r captured candidates targets retire expires)) := by
  simp only [guard, Bool.and_eq_true, Option.isNone_iff_eq_none, List.all_eq_true,
    decide_eq_true_eq] at ok
  obtain ⟨⟨⟨_, fresh⟩, _⟩, issued⟩ := ok
  refine ⟨?_, inv.tomb.frame rfl rfl rfl rfl, ?_, inv.grace.frame rfl rfl⟩
  · refine inv.lock.replace rfl rfl ?_ ?_
    · intro old hr
      rw [fresh] at hr
      cases hr
    · intro applying
      cases applying
  · refine inv.store.replace rfl rfl rfl rfl rfl rfl ?_
    intro a ha
    simp only [Run.planned, List.mem_map] at ha
    obtain ⟨target, ht, rfl⟩ := ha
    exact issued target ht

/-- Storing a failed plan preserves the invariant. -/
theorem Inv.planBlocked (inv : Inv s) {r : Nat} (ok : guard s (.planBlocked r) = true) :
    Inv (apply s (.planBlocked r)) := by
  simp only [guard, Option.isNone_iff_eq_none] at ok
  refine ⟨?_, inv.tomb.frame rfl rfl rfl rfl, ?_, inv.grace.frame rfl rfl⟩
  · refine inv.lock.replace rfl rfl ?_ ?_
    · intro old hr
      rw [ok] at hr
      cases hr
    · intro applying
      cases applying
  · refine inv.store.replace rfl rfl rfl rfl rfl rfl ?_
    intro a ha
    simp [Run.planned] at ha

/-- Moving a planned run to `aborted` preserves the invariant. -/
theorem Inv.aborted (inv : Inv s) {r : Nat} {run : Run} (hr : s.runs r = some run)
    (planned : run.phase = .planned) :
    Inv { s with runs := s.runs.set r { run with phase := .aborted } } := by
  refine ⟨?_, inv.tomb.frame rfl rfl rfl rfl, ?_, inv.grace.frame rfl rfl⟩
  · refine inv.lock.replace rfl rfl ?_ ?_
    · intro old ho applying
      rw [hr] at ho
      cases ho
      rw [planned] at applying
      cases applying
    · intro applying
      cases applying
  · exact inv.store.replace rfl rfl rfl rfl rfl rfl
      (fun a ha => inv.store.actions_issued r run a hr ha)

/-- Cancelling a planned run preserves the invariant. -/
theorem Inv.abort (inv : Inv s) {r : Nat} (ok : guard s (.abort r) = true) :
    Inv (apply s (.abort r)) := by
  simp only [guard] at ok
  cases hr : s.runs r with
  | none => simp [hr] at ok
  | some run =>
    simp only [hr, beq_iff_eq] at ok
    simp only [apply, hr]
    exact inv.aborted hr ok

/-- Expiring a planned run preserves the invariant. -/
theorem Inv.expire (inv : Inv s) {r now : Nat} (ok : guard s (.expire r now) = true) :
    Inv (apply s (.expire r now)) := by
  simp only [guard] at ok
  cases hr : s.runs r with
  | none => simp [hr] at ok
  | some run =>
    simp only [hr, Bool.and_eq_true, beq_iff_eq] at ok
    simp only [apply, hr]
    exact inv.aborted hr ok.1

/-! ## Apply -/

/-- What a scan of the manifests naming a digest establishes for one of
them. -/
theorem parentsAll_test {d : Nat} {test : Nat → Blob → Bool} {m : Nat} {parent : Blob}
    (h : s.parentsAll d test = true) (known : m ∈ s.known) (hm : s.blobs m = some parent)
    (hc : d ∈ parent.children) : test m parent = true := by
  have := List.all_eq_true.mp h m known
  simp only [hm] at this
  simpa [hc] using this

/-- What the apply-time check of a candidate establishes. -/
theorem collectable_iff {run : Run} {now d : Nat} :
    collectable s run now d = true ↔
      ∃ row, s.blobs d = some row ∧ row.lifecycle = .active ∧ unrootedFor s run d = true ∧
        parentsIn s run d = true ∧ graceOk s run now row = true ∧ covered run d row = true := by
  unfold collectable
  cases s.blobs d <;> simp [and_assoc]

/-- What the guard of `apply` establishes. -/
theorem guard_apply {r now : Nat} (ok : guard s (.apply r now) = true) :
    s.lock = none ∧ s.fence = none ∧ ∃ run, s.runs r = some run ∧ run.phase = .planned ∧
      run.captured = s.epoch ∧ now < run.expires ∧
      (run.retire = true → s.routeEnabled = false) ∧
      ∀ c ∈ run.candidates, collectable s run now c = true := by
  simp only [guard, Bool.and_eq_true, State.unlocked_iff] at ok
  obtain ⟨⟨free, unfenced⟩, rest⟩ := ok
  cases hr : s.runs r with
  | none => simp [hr] at rest
  | some run =>
    simp only [hr, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq, List.all_eq_true,
      Bool.not_eq_true', Bool.and_eq_false_iff] at rest
    obtain ⟨⟨⟨⟨planned, captured⟩, open_⟩, route⟩, candidates⟩ := rest
    refine ⟨free, unfenced, run, rfl, planned, captured, open_, ?_, candidates⟩
    intro retiring
    rcases route with no | off
    · rw [retiring] at no
      cases no
    · exact off

/-- What `apply` does when the run exists. -/
theorem apply_apply {r now : Nat} {run : Run} (hr : s.runs r = some run) :
    apply s (.apply r now) =
      { s with
        lock := some r
        epoch := s.epoch + 1
        blobs := fun d => (s.blobs d).map (tombstoneIn run.candidates now d)
        roots := s.roots.filter fun root =>
          !(run.retire && root.kind.catalogOwned && run.candidates.contains root.digest)
        runs := s.runs.set r { run with phase := .applying } } := by
  simp only [apply, hr]

/-- A candidate's row after an apply is tombstoned and stamped. -/
theorem tombstoneIn_in {candidates : List Nat} {now d : Nat} {row : Blob}
    (h : candidates.contains d = true) :
    tombstoneIn candidates now d row = { row.stamp now with lifecycle := .tombstoned } := by
  unfold tombstoneIn
  simp only [h, ↓reduceIte]

/-- A row outside the run is untouched by an apply. -/
theorem tombstoneIn_out {candidates : List Nat} {now d : Nat} {row : Blob}
    (h : candidates.contains d = false) : tombstoneIn candidates now d row = row := by
  unfold tombstoneIn
  simp only [h, Bool.false_eq_true, ↓reduceIte]

/-- Applying a run preserves the invariant. -/
theorem Inv.applied (inv : Inv s) {r now : Nat} (ok : guard s (.apply r now) = true) :
    Inv (apply s (.apply r now)) := by
  obtain ⟨free, _, run, hr, planned, _, _, _, candidates⟩ := guard_apply ok
  rw [apply_apply hr]
  let after := s.roots.filter fun root =>
    !(run.retire && root.kind.catalogOwned && run.candidates.contains root.digest)
  have children : ∀ d row, (tombstoneIn run.candidates now d row).children = row.children := by
    intro d row; unfold tombstoneIn; split <;> rfl
  have placed : ∀ d row, (tombstoneIn run.candidates now d row).placed = row.placed := by
    intro d row; unfold tombstoneIn; split <;> rfl
  have check : ∀ d, run.candidates.contains d = true → collectable s run now d = true :=
    fun d hd => candidates d (List.contains_iff_mem.mp hd)
  -- A row that is not active afterwards is a candidate.
  have isCandidate : ∀ d before, s.blobs d = some before →
      (tombstoneIn run.candidates now d before).lifecycle ≠ .active →
        run.candidates.contains d = true := by
    intro d before hs dead
    cases cand : run.candidates.contains d with
    | true => rfl
    | false =>
      rw [tombstoneIn_out cand] at dead
      exact absurd (inv.tomb.all_active free hs) dead
  -- No root afterwards names a candidate.
  have unrooted : ∀ d, run.candidates.contains d = true → ∀ root ∈ after, root.digest ≠ d := by
    intro d cand root hroot eq
    obtain ⟨_, _, _, noRoot, _⟩ := collectable_iff.mp (check d cand)
    obtain ⟨old, keep⟩ := List.mem_filter.mp hroot
    have allowed := List.all_eq_true.mp noRoot root old
    simp only [eq, bne_self_eq_false, Bool.false_or, Bool.and_eq_true] at allowed
    simp [allowed.1, allowed.2, eq] at keep
    exact keep (List.contains_iff_mem.mp cand)
  -- Every root of a digest outside the run is still there.
  have keptRoot : ∀ d, run.candidates.contains d = false → ∀ root ∈ s.roots,
      root.digest = d → root ∈ after := by
    intro d cand root hroot eq
    have notMem : d ∉ run.candidates := by
      intro mem
      rw [List.contains_iff_mem.mpr mem] at cand
      cases cand
    exact List.mem_filter.mpr ⟨hroot, by simp [eq, notMem]⟩
  refine ⟨?_, ?_, ?_, ?_⟩
  · constructor
    · intro r' hl
      cases hl
      exact ⟨{ run with phase := .applying }, by simp [Map.set], rfl⟩
    · intro r' run' hr' applying
      rcases set_cases hr' with ⟨rfl, _⟩ | ⟨_, old⟩
      · rfl
      · have := inv.lock.applying r' run' old applying
        rw [free] at this
        cases this
  · refine ⟨?_, ?_, ?_, ?_, ?_⟩
    · intro d row _ _ h
      cases h
    · intro d row hb dead root hroot
      obtain ⟨before, hs, rfl⟩ := map_some (f := tombstoneIn run.candidates now) hb
      exact unrooted d (isCandidate d before hs dead) root hroot
    · intro d row m parent hb dead hm hc
      obtain ⟨before, hs, rfl⟩ := map_some (f := tombstoneIn run.candidates now) hb
      obtain ⟨above, hp, rfl⟩ := map_some (f := tombstoneIn run.candidates now) hm
      rw [children] at hc
      obtain ⟨_, _, _, _, named, _⟩ := collectable_iff.mp (check d (isCandidate d before hs dead))
      have inRun : run.candidates.contains m = true :=
        parentsAll_test named (inv.tomb.known m above hp) hp hc
      rw [tombstoneIn_in inRun]
      simp
    · refine closed_rewrite (s := s) (f := tombstoneIn run.candidates now) inv.tomb.closed
        (fun _ => rfl) children ?_ ?_
      · intro d row hs _
        rw [inv.tomb.all_active free hs]
        decide
      · intro d row _ alive
        unfold tombstoneIn
        split
        · simp
        · exact alive
    · intro d row hb
      obtain ⟨before, hs, _⟩ := map_some (f := tombstoneIn run.candidates now) hb
      exact inv.tomb.known d before hs
  · refine inv.store.rewrite (f := tombstoneIn run.candidates now) (fun _ => rfl) placed ?_
      rfl rfl rfl rfl ?_
    · intro d row hs _
      rw [inv.tomb.all_active free hs]
      decide
    · intro r' run' a hr' ha
      rcases set_cases hr' with ⟨_, rfl⟩ | ⟨_, old⟩
      · exact inv.store.actions_issued r run a hr ha
      · exact inv.store.actions_issued r' run' a old ha
  · refine ⟨?_, ?_⟩
    · intro d row hb isRooted
      obtain ⟨before, hs, rfl⟩ := map_some (f := tombstoneIn run.candidates now) hb
      have isRooted : rooted after d = true := isRooted
      obtain ⟨root, hroot, eq⟩ := rooted_iff.mp isRooted
      cases cand : run.candidates.contains d with
      | true => exact absurd eq (unrooted d cand root hroot)
      | false =>
        rw [tombstoneIn_out cand]
        exact inv.grace.rooted_unstamped d before hs
          (rooted_iff.mpr ⟨root, (List.mem_filter.mp hroot).1, eq⟩)
    · intro d row hb isUnrooted
      obtain ⟨before, hs, rfl⟩ := map_some (f := tombstoneIn run.candidates now) hb
      have isUnrooted : rooted after d = false := isUnrooted
      cases cand : run.candidates.contains d with
      | true =>
        rw [tombstoneIn_in cand]
        simp [Blob.stamp]
      | false =>
        rw [tombstoneIn_out cand]
        refine inv.grace.unrooted_stamped d before hs ?_
        cases was : rooted s.roots d with
        | false => rfl
        | true =>
          obtain ⟨root, hroot, eq⟩ := rooted_iff.mp was
          rw [rooted_iff.mpr ⟨root, keptRoot d cand root hroot eq, eq⟩] at isUnrooted
          cases isUnrooted

/-! ## Deletion -/

/-- What the guard of `dispatch` establishes. -/
theorem guard_dispatch {r i : Nat} (ok : guard s (.dispatch r i) = true) :
    s.lock = some r ∧ ∃ run a row, s.action r i = some (run, a) ∧ a.phase = .waiting ∧
      s.blobs a.digest = some row ∧ row.lifecycle ≠ .active ∧
      s.parentsAll a.digest (fun _ parent => parent.lifecycle == .deleting) = true := by
  simp only [guard, Bool.and_eq_true, beq_iff_eq] at ok
  obtain ⟨lock, rest⟩ := ok
  cases ha : s.action r i with
  | none => simp [ha] at rest
  | some pair =>
    obtain ⟨run, a⟩ := pair
    simp only [ha, Bool.and_eq_true, beq_iff_eq] at rest
    obtain ⟨⟨waiting, tomb⟩, parents⟩ := rest
    cases hb : s.blobs a.digest with
    | none => simp [hb] at tomb
    | some row =>
      refine ⟨lock, run, a, row, rfl, waiting, hb, ?_, parents⟩
      simpa [hb] using tomb

/-- What `dispatch` does when the action exists. -/
theorem apply_dispatch {r i : Nat} {run : Run} {a : Action}
    (ha : s.action r i = some (run, a)) :
    apply s (.dispatch r i) =
      { s with
        blobs := fun d => (s.blobs d).map (markDeleting a.digest d)
        intents := ⟨a.placement, a.digest, a.version⟩ :: s.intents
        runs := s.runs.set r (run.setPhase i a .sent) } := by
  simp only [apply, ha]

/-- Recording a delete request preserves the invariant. -/
theorem Inv.dispatch (inv : Inv s) {r i : Nat} (ok : guard s (.dispatch r i) = true) :
    Inv (apply s (.dispatch r i)) := by
  obtain ⟨lock, run, a, target, ha, _, htarget, dead, parents⟩ := guard_dispatch ok
  obtain ⟨hr, hi⟩ := State.action_eq.mp ha
  rw [apply_dispatch ha]
  have children : ∀ d row, (markDeleting a.digest d row).children = row.children := by
    intro d row; unfold markDeleting; split <;> rfl
  -- A row other than the target is untouched.
  have other : ∀ d row, d ≠ a.digest → markDeleting a.digest d row = row := by
    intro d row ne
    simp [markDeleting, ne]
  -- A row that is not `deleting` afterwards is not the target.
  have notTarget : ∀ d row, (markDeleting a.digest d row).lifecycle ≠ .deleting →
      d ≠ a.digest := by
    intro d row alive eq
    simp [markDeleting, eq] at alive
  refine ⟨?_, ?_, ?_, ?_⟩
  · exact inv.lock.replace rfl rfl (fun old ho applying => by
      rw [hr] at ho
      cases ho
      exact applying) (fun _ => lock)
  · refine ⟨?_, ?_, ?_, ?_, ?_⟩
    · intro d row _ _ h
      rw [lock] at h
      cases h
    · intro d row hb gone root hroot
      obtain ⟨before, hs, rfl⟩ := map_some (f := markDeleting a.digest) hb
      by_cases same : d = a.digest
      · subst same
        rw [htarget] at hs
        cases hs
        exact inv.tomb.tomb_unrooted _ target htarget dead root hroot
      · rw [other d before same] at gone
        exact inv.tomb.tomb_unrooted d before hs gone root hroot
    · intro d row m parent hb gone hm hc
      obtain ⟨before, hs, rfl⟩ := map_some (f := markDeleting a.digest) hb
      obtain ⟨above, hp, rfl⟩ := map_some (f := markDeleting a.digest) hm
      rw [children] at hc
      by_cases top : m = a.digest
      · simp [markDeleting, top]
      · rw [other m above top]
        by_cases same : d = a.digest
        · subst same
          rw [htarget] at hs
          cases hs
          exact inv.tomb.tomb_parents _ target m above htarget dead hp hc
        · rw [other d before same] at gone
          exact inv.tomb.tomb_parents d before m above hs gone hp hc
    · intro m parent c hm alive hc
      obtain ⟨above, hp, rfl⟩ := map_some (f := markDeleting a.digest) hm
      have top := notTarget m above alive
      rw [other m above top] at alive hc
      obtain ⟨child, hchild, living⟩ := inv.tomb.closed m above c hp alive hc
      have ne : c ≠ a.digest := by
        intro eq
        have isDeleting := parentsAll_test parents (inv.tomb.known m above hp) hp (eq ▸ hc)
        exact alive (by simpa using isDeleting)
      exact ⟨child, by simp [hchild, other c child ne], living⟩
    · intro d row hb
      obtain ⟨before, hs, _⟩ := map_some (f := markDeleting a.digest) hb
      exact inv.tomb.known d before hs
  · refine ⟨?_, ?_, inv.store.store_issued, ?_, ?_, ?_⟩
    · intro d row p hb alive hp
      obtain ⟨before, hs, rfl⟩ := map_some (f := markDeleting a.digest) hb
      have ne := notTarget d before alive
      rw [other d before ne] at alive hp
      obtain ⟨w, had, above⟩ := inv.store.kept d before p hs alive hp
      refine ⟨w, had, ?_⟩
      intro i hi hpl hd
      rcases List.mem_cons.mp hi with rfl | old
      · exact absurd hd.symm ne
      · exact above i old hpl hd
    · intro j hj
      rcases List.mem_cons.mp hj with rfl | old
      · exact inv.store.actions_issued r run a hr (List.mem_of_getElem? hi)
      · exact inv.store.intents_issued j old
    · intro r' run' b hr' hb
      rcases set_cases hr' with ⟨_, rfl⟩ | ⟨_, old⟩
      · exact setPhase_issued inv.store hr hi .sent b hb
      · exact inv.store.actions_issued r' run' b old hb
    · intro d wrote hc
      show (s.blobs d).map (markDeleting a.digest d) = none
      rw [inv.store.claim_fresh d wrote hc]
      rfl
    · intro d wrote p w hc hw
      obtain ⟨w', had, le, above⟩ := inv.store.claim_wrote d wrote p w hc hw
      refine ⟨w', had, le, ?_⟩
      intro i hi hpl hd
      rcases List.mem_cons.mp hi with rfl | old
      · have none := inv.store.claim_fresh d wrote hc
        have : a.digest = d := hd
        rw [← this, htarget] at none
        cases none
      · exact above i old hpl hd
  · refine ⟨?_, ?_⟩
    · intro d row hb isRooted
      obtain ⟨before, hs, rfl⟩ := map_some (f := markDeleting a.digest) hb
      have := inv.grace.rooted_unstamped d before hs isRooted
      unfold markDeleting
      split <;> exact this
    · intro d row hb isUnrooted
      obtain ⟨before, hs, rfl⟩ := map_some (f := markDeleting a.digest) hb
      have := inv.grace.unrooted_stamped d before hs isUnrooted
      unfold markDeleting
      split <;> exact this

/-- A delete request never creates an object. -/
theorem delete_sub {p d v p' d' w : Nat}
    (h : (if s.store p d = some v then setObject s.store p d none else s.store) p' d' = some w) :
    s.store p' d' = some w := by
  split at h
  · unfold setObject at h
    by_cases same : p' = p ∧ d' = d
    · simp [same] at h
    · simpa [same] using h
  · exact h

/-- The provider acting on a recorded delete request preserves the
invariant. -/
theorem Inv.providerDelete (inv : Inv s) {p d v : Nat}
    (ok : guard s (.providerDelete p d v) = true) : Inv (apply s (.providerDelete p d v)) := by
  have recorded : (⟨p, d, v⟩ : Intent) ∈ s.intents := by simpa [guard] using ok
  refine ⟨inv.lock.frame rfl rfl, inv.tomb.frame rfl rfl rfl rfl, ?_, inv.grace.frame rfl rfl⟩
  refine ⟨?_, inv.store.intents_issued, ?_, inv.store.actions_issued, inv.store.claim_fresh, ?_⟩
  · intro d' row p' hb alive hp
    obtain ⟨w, had, above⟩ := inv.store.kept d' row p' hb alive hp
    exact ⟨w, delete_keeps had above recorded, above⟩
  · intro p' d' w hw
    exact inv.store.store_issued p' d' w (delete_sub hw)
  · intro d' wrote p' w hc hw
    obtain ⟨w', had, le, above⟩ := inv.store.claim_wrote d' wrote p' w hc hw
    exact ⟨w', delete_keeps had
      (fun i hi hpl hd => Nat.lt_of_lt_of_le (above i hi hpl hd) le) recorded, le, above⟩

/-- Moving an action of the lock's run to another phase preserves the
invariant. -/
theorem Inv.setPhase (inv : Inv s) {r i : Nat} {run : Run} {a : Action}
    (lock : s.lock = some r) (ha : s.action r i = some (run, a)) (phase : ActionPhase) :
    Inv { s with runs := s.runs.set r (run.setPhase i a phase) } := by
  obtain ⟨hr, hi⟩ := State.action_eq.mp ha
  refine ⟨?_, inv.tomb.frame rfl rfl rfl rfl, ?_, inv.grace.frame rfl rfl⟩
  · exact inv.lock.replace rfl rfl (fun old ho applying => by
      rw [hr] at ho
      cases ho
      exact applying) (fun _ => lock)
  · exact inv.store.replace rfl rfl rfl rfl rfl rfl (setPhase_issued inv.store hr hi phase)

/-- Recording a confirmation preserves the invariant. -/
theorem Inv.confirm (inv : Inv s) {r i : Nat} (ok : guard s (.confirm r i) = true) :
    Inv (apply s (.confirm r i)) := by
  simp only [guard, Bool.and_eq_true, beq_iff_eq] at ok
  cases ha : s.action r i with
  | none => simp [ha] at ok
  | some pair =>
    obtain ⟨run, a⟩ := pair
    simp only [apply, ha]
    exact inv.setPhase ok.1 ha .confirmed

/-- Recording an action dead preserves the invariant. -/
theorem Inv.giveUp (inv : Inv s) {r i : Nat} (ok : guard s (.giveUp r i) = true) :
    Inv (apply s (.giveUp r i)) := by
  simp only [guard, Bool.and_eq_true, beq_iff_eq] at ok
  cases ha : s.action r i with
  | none => simp [ha] at ok
  | some pair =>
    obtain ⟨run, a⟩ := pair
    simp only [apply, ha]
    exact inv.setPhase ok.1 ha .dead

/-- Recording an untracked-object delete request preserves the invariant: the
digest has no row and no claim, so no kept object and no claimed write is
within its reach. -/
theorem Inv.repair (inv : Inv s) {p d v : Nat} (ok : guard s (.repair p d v) = true) :
    Inv (apply s (.repair p d v)) := by
  simp only [guard, Bool.and_eq_true, Option.isNone_iff_eq_none, decide_eq_true_eq] at ok
  obtain ⟨⟨noRow, noClaim⟩, issued⟩ := ok
  refine ⟨inv.lock.frame rfl rfl, inv.tomb.frame rfl rfl rfl rfl, ?_, inv.grace.frame rfl rfl⟩
  refine ⟨?_, ?_, inv.store.store_issued, inv.store.actions_issued, inv.store.claim_fresh, ?_⟩
  · intro d' row p' hb alive hp
    obtain ⟨w, had, above⟩ := inv.store.kept d' row p' hb alive hp
    refine ⟨w, had, ?_⟩
    intro i hi hpl hd
    rcases List.mem_cons.mp hi with rfl | old
    · have same : d = d' := hd
      have found : s.blobs d' = some row := hb
      rw [← same, noRow] at found
      cases found
    · exact above i old hpl hd
  · intro i hi
    rcases List.mem_cons.mp hi with rfl | old
    · exact issued
    · exact inv.store.intents_issued i old
  · intro d' wrote p' w hc hw
    obtain ⟨w', had, le, above⟩ := inv.store.claim_wrote d' wrote p' w hc hw
    refine ⟨w', had, le, ?_⟩
    intro i hi hpl hd
    rcases List.mem_cons.mp hi with rfl | old
    · have same : d = d' := hd
      have found : s.claims d' = some wrote := hc
      rw [← same, noClaim] at found
      cases found
    · exact above i old hpl hd

/-! ## Finalize -/

/-- A row found after finalization was there before, was not `deleting`, is
now active, and is otherwise unchanged. -/
theorem settle_some {blobs : Map Nat Blob} {d : Nat} {row : Blob}
    (h : settle blobs d = some row) :
    ∃ before, blobs d = some before ∧ before.lifecycle ≠ .deleting ∧
      row = { before with lifecycle := .active } := by
  unfold settle at h
  cases hb : blobs d with
  | none => simp [hb] at h
  | some before =>
    simp only [hb] at h
    cases hl : before.lifecycle with
    | active =>
      simp only [hl, Option.some.injEq] at h
      refine ⟨before, rfl, by simp [hl], ?_⟩
      rw [← h, ← hl]
    | tombstoned =>
      simp only [hl, Option.some.injEq] at h
      exact ⟨before, rfl, by simp [hl], h.symm⟩
    | deleting => simp [hl] at h

/-- A row that is not `deleting` is still there after finalization, active. -/
theorem settle_keeps {blobs : Map Nat Blob} {d : Nat} {before : Blob}
    (h : blobs d = some before) (alive : before.lifecycle ≠ .deleting) :
    settle blobs d = some { before with lifecycle := .active } := by
  unfold settle
  simp only [h]
  cases hl : before.lifecycle with
  | active =>
    have : before = { before with lifecycle := .active } := by rw [← hl]
    simp only [Option.some.injEq]
    exact this
  | tombstoned => rfl
  | deleting => exact absurd hl alive

/-- Finalizing a run preserves the invariant. -/
theorem Inv.finalize (inv : Inv s) {r : Nat} (ok : guard s (.finalize r) = true) :
    Inv (apply s (.finalize r)) := by
  simp only [guard, Bool.and_eq_true, beq_iff_eq] at ok
  obtain ⟨lock, rest⟩ := ok
  cases hr : s.runs r with
  | none => simp [hr] at rest
  | some run =>
    simp only [apply, hr]
    refine ⟨?_, ?_, ?_, ?_⟩
    · constructor
      · intro r' hl
        cases hl
      · intro r' run' hr' applying
        rcases set_cases hr' with ⟨_, rfl⟩ | ⟨ne, old⟩
        · cases applying
        · have := inv.lock.applying r' run' old applying
          rw [lock] at this
          exact absurd (Option.some.inj this).symm ne
    · have active : ∀ d row, settle s.blobs d = some row → row.lifecycle = .active := by
        intro d row hb
        obtain ⟨_, _, _, rfl⟩ := settle_some hb
        rfl
      refine ⟨fun d row hb gone => absurd (active d row hb) gone,
        fun d row hb gone => absurd (active d row hb) gone,
        fun d row m parent hb gone => absurd (active d row hb) gone, ?_, ?_⟩
      · intro m parent c hm _ hc
        obtain ⟨above, hp, alive, rfl⟩ := settle_some hm
        obtain ⟨child, hchild, living⟩ := inv.tomb.closed m above c hp alive hc
        exact ⟨_, settle_keeps hchild living, by simp⟩
      · intro d row hb
        obtain ⟨before, hs, _, _⟩ := settle_some hb
        exact inv.tomb.known d before hs
    · refine ⟨?_, inv.store.intents_issued, inv.store.store_issued, ?_, ?_, inv.store.claim_wrote⟩
      · intro d row p hb _ hp
        obtain ⟨before, hs, alive, rfl⟩ := settle_some hb
        exact inv.store.kept d before p hs alive hp
      · intro r' run' a hr' ha
        rcases set_cases hr' with ⟨_, rfl⟩ | ⟨_, old⟩
        · exact inv.store.actions_issued r run a hr ha
        · exact inv.store.actions_issued r' run' a old ha
      · intro d wrote hc
        show settle s.blobs d = none
        unfold settle
        rw [inv.store.claim_fresh d wrote hc]
    · refine ⟨?_, ?_⟩
      · intro d row hb isRooted
        obtain ⟨before, hs, _, rfl⟩ := settle_some hb
        exact inv.grace.rooted_unstamped d before hs isRooted
      · intro d row hb isUnrooted
        obtain ⟨before, hs, _, rfl⟩ := settle_some hb
        exact inv.grace.unrooted_stamped d before hs isUnrooted

/-! ## Every step -/

/-- A step that writes none of the fields the invariant reads preserves it. -/
theorem Inv.frame (inv : Inv s) {t : State} (lock : t.lock = s.lock) (runs : t.runs = s.runs)
    (blobs : t.blobs = s.blobs) (roots : t.roots = s.roots) (known : t.known = s.known)
    (store : t.store = s.store) (intents : t.intents = s.intents)
    (next : t.nextVersion = s.nextVersion) (claims : t.claims = s.claims) : Inv t :=
  ⟨inv.lock.frame lock runs, inv.tomb.frame blobs roots lock known,
    inv.store.runs blobs store intents next claims (by rw [runs]; exact inv.store.actions_issued),
    inv.grace.frame blobs roots⟩

/-- Every step preserves the invariant. -/
theorem Inv.step {s t : State} (inv : Inv s) (step : Step s t) : Inv t := by
  obtain ⟨e, ok, rfl⟩ := step
  cases e with
  | claim d => exact inv.claim ok
  | put d p => exact inv.put ok
  | latePut d p => exact inv.latePut d p
  | catalog d children placed size now => exact inv.catalog ok
  | releaseClaim d => exact inv.releaseClaim d
  | addRoot kind source d => exact inv.addRoot ok
  | dropRoot kind source d now => exact inv.dropRoot kind source d now
  | setGrace seconds => exact inv.frame rfl rfl rfl rfl rfl rfl rfl rfl rfl
  | setRoute enabled => exact inv.frame rfl rfl rfl rfl rfl rfl rfl rfl rfl
  | plan r captured candidates targets retire expires => exact inv.plan ok
  | planBlocked r => exact inv.planBlocked ok
  | apply r now => exact inv.applied ok
  | abort r => exact inv.abort ok
  | expire r now => exact inv.expire ok
  | dispatch r i => exact inv.dispatch ok
  | providerDelete p d v => exact inv.providerDelete ok
  | confirm r i => exact inv.confirm ok
  | giveUp r i => exact inv.giveUp ok
  | finalize r => exact inv.finalize ok
  | repair p d v => exact inv.repair ok
  | fenceTake op => exact inv.frame rfl rfl rfl rfl rfl rfl rfl rfl rfl
  | fenceRelease op => exact inv.frame rfl rfl rfl rfl rfl rfl rfl rfl rfl

/-- The invariant holds in every state reachable from one that satisfies
it. -/
theorem Inv.reach {s t : State} (run : Star Step s t) (inv : Inv s) : Inv t :=
  Star.invariant (inv := Inv) (fun _ _ i st => Inv.step i st) run inv

/-- The invariant holds in every state reachable from the empty registry. -/
theorem Inv.reachable {s : State} (run : Star Step State.initial s) : Inv s :=
  Inv.reach run Inv.initial

end Hub.Oci
