import Hub.Oci.Liveness

/-!
# The OCI registry: what one step can touch

`Hub.Oci.Gc` has twenty-two steps. A mechanism that shares the registry with
them (an upload session, the tag tables, an inventory build, a deletion
operation, a repair plan, the quota ledger) has to know, for each column it
depends on, which steps can change it. This module answers that once, column
by column, so that the modules that join a mechanism to the registry
(`Hub.Oci.Refine*`, `Hub.Oci.Registry`) argue from a short list of facts and
not from the twenty-two cases.

Each fact has the same shape: the column is as it was, unless the step is
one of a named few. An implementer can read the list as the write set of
every transaction:

* **Epoch.** `Event.bumps` names the steps that advance the mutation epoch:
  `claim`, `catalog`, `addRoot`, `setGrace`, `setRoute`, `apply`, `finalize`,
  `fenceTake`. Every other step leaves it alone (`epoch_same`), and each of
  those adds exactly one (`epoch_bump`).
* **Lock and fence.** Only `apply` and `finalize` write the lock; only
  `fenceTake` and `fenceRelease` write the fence (`lock_same`, `fence_same`).
  The two are never held together (`Excl`).
* **Claims.** Only `claim`, `put`, `catalog`, and `releaseClaim` write the
  claim of a digest, each only for the digest it names (`claims_same`). A
  claim appears only by `claim` (`claim_added`), and while it exists the
  writes it records only grow (`claim_wrote_kept`).
* **Rows.** A row appears only by `catalog` and disappears only by
  `finalize`; every other step keeps its size, placements, and edges
  (`row_added`, `row_kept`). Neither a row nor a claim appears in a step that
  leaves the epoch alone (`quiet_adds_no_row`, `quiet_adds_no_claim`), which
  is what lets a plan trust an epoch comparison.
* **Roots.** A root appears only by the `addRoot` that names it, and
  disappears only by the `dropRoot` that names it or by a retiring `apply`
  that takes a catalog-owned root of one of its candidates (`root_added`,
  `root_kept`).
* **Objects.** An object appears only by a `put` or `latePut` of its key and
  disappears only by a `providerDelete` of its key (`present_added`,
  `present_kept`). Upload versions only grow (`next_mono`).
* **Lifecycle.** An active row stops being active only by an `apply` that
  lists it and whose re-check of it passed in that transaction
  (`inactive_only_by_apply`).
* **Placements.** Every row names at least one placement (`Placed`).

## Theorems

* `guard_finalize`: what the guard of `finalize` establishes.
* `epoch_same`, `epoch_bump`, `epoch_mono`: the epoch.
* `lock_same`, `fence_same`, `Excl.initial`, `Excl.step`, `Excl.reach`: the
  lock and the fence.
* `claims_same`, `claim_added`, `claim_wrote_kept`, `quiet_adds_no_claim`:
  claims.
* `row_added`, `row_kept`, `quiet_adds_no_row`: rows.
* `root_added`, `root_kept`: roots.
* `present_added`, `present_kept`, `next_mono`: objects and versions.
* `inactive_only_by_apply`: how an active row stops being active.
* `guard_catalog_placed`, `Placed.initial`, `Placed.step`, `Placed.reach`:
  every row names a placement.
-/

namespace Hub.Oci

variable {s : State}

/-! ## The epoch -/

/-- Whether a step advances the mutation epoch. -/
def Event.bumps : Event → Bool
  | .claim _ | .catalog _ _ _ _ _ | .addRoot _ _ _ | .setGrace _ | .setRoute _ | .apply _ _
  | .finalize _ | .fenceTake _ => true
  | _ => false

/-- What the guard of `finalize` establishes. -/
theorem guard_finalize {r : Nat} (ok : guard s (.finalize r) = true) :
    s.lock = some r ∧ ∃ run, s.runs r = some run ∧
      run.actions.all (fun a => a.phase.terminal) = true := by
  simp only [guard, Bool.and_eq_true, beq_iff_eq] at ok
  obtain ⟨lock, rest⟩ := ok
  cases hr : s.runs r with
  | none => simp [hr] at rest
  | some run => exact ⟨lock, run, rfl, by simpa [hr] using rest⟩

/-- A step that is not one of the epoch-advancing ones leaves the epoch
alone. -/
theorem epoch_same {e : Event} (quiet : e.bumps = false) : (apply s e).epoch = s.epoch := by
  cases e <;>
    first
    | (simp [Event.bumps] at quiet; done)
    | rfl
    | (simp only [apply]; split <;> rfl)

/-- Each epoch-advancing step adds exactly one. -/
theorem epoch_bump {e : Event} (loud : e.bumps = true) (ok : Allowed s e) :
    (apply s e).epoch = s.epoch + 1 := by
  cases e <;>
    first
    | (simp [Event.bumps] at loud; done)
    | rfl
    | skip
  · obtain ⟨_, _, run, hr, _⟩ := guard_apply ok
    rw [apply_apply hr]
  · obtain ⟨_, run, hr, _⟩ := guard_finalize ok
    rw [apply_finalize hr]

/-- The epoch never goes back. -/
theorem epoch_mono {e : Event} (ok : Allowed s e) : s.epoch ≤ (apply s e).epoch := by
  cases loud : e.bumps with
  | false => rw [epoch_same loud]; exact Nat.le_refl _
  | true => rw [epoch_bump loud ok]; exact Nat.le_succ _

/-! ## The lock and the fence -/

/-- Only `apply` and `finalize` write the lock. -/
theorem lock_same {e : Event} (notApply : ∀ r now, e ≠ .apply r now)
    (notFinalize : ∀ r, e ≠ .finalize r) : (apply s e).lock = s.lock := by
  cases e <;>
    first
    | rfl
    | (simp only [apply]; split <;> rfl)
    | exact absurd rfl (notApply _ _)
    | exact absurd rfl (notFinalize _)

/-- Only `fenceTake` and `fenceRelease` write the fence. -/
theorem fence_same {e : Event} (notTake : ∀ op, e ≠ .fenceTake op)
    (notRelease : ∀ op, e ≠ .fenceRelease op) : (apply s e).fence = s.fence := by
  cases e <;>
    first
    | exact absurd rfl (notTake _)
    | exact absurd rfl (notRelease _)
    | rfl
    | (simp only [apply]; split <;> rfl)

/-- The lock and the fence are never held together: a run is applied only
with the fence free, and the fence is taken only with the lock free. -/
def Excl (s : State) : Prop :=
  s.lock = none ∨ s.fence = none

/-- An empty registry holds neither. -/
theorem Excl.initial : Excl State.initial :=
  .inl rfl

/-- Every step keeps the lock and the fence exclusive. -/
theorem Excl.step {e : Event} (h : Excl s) (ok : Allowed s e) : Excl (apply s e) := by
  cases e with
  | apply r now =>
    obtain ⟨_, unfenced, run, hr, _⟩ := guard_apply ok
    rw [apply_apply hr]
    exact .inr unfenced
  | finalize r =>
    obtain ⟨_, run, hr, _⟩ := guard_finalize ok
    rw [apply_finalize hr]
    exact .inl rfl
  | fenceTake op =>
    simp only [Allowed, guard, State.unlocked_iff] at ok
    exact .inl ok.1
  | fenceRelease op => exact .inr rfl
  | _ =>
    first
    | exact h
    | (simp only [apply]; split <;> exact h)

/-- The lock and the fence are exclusive in every reachable state. -/
theorem Excl.reach {t : State} (run : Star Step s t) (h : Excl s) : Excl t :=
  Star.invariant (inv := Excl) (fun _ _ i st => by obtain ⟨e, ok, rfl⟩ := st; exact i.step ok)
    run h

/-! ## Claims -/

/-- Only `claim`, `put`, `catalog`, and `releaseClaim` of a digest write its
claim. -/
theorem claims_same {e : Event} {d : Nat} (notClaim : e ≠ .claim d)
    (notPut : ∀ p, e ≠ .put d p) (notRelease : e ≠ .releaseClaim d)
    (notCatalog : ∀ children placed size now, e ≠ .catalog d children placed size now) :
    (apply s e).claims d = s.claims d := by
  cases e with
  | claim d' =>
    have ne : d ≠ d' := fun eq => notClaim (by rw [eq])
    exact Map.set_other _ _ ne
  | put d' p =>
    have ne : d ≠ d' := fun eq => notPut p (by rw [eq])
    simp only [apply]
    split
    · exact Map.set_other _ _ ne
    · rfl
  | catalog d' children placed size now =>
    have ne : d ≠ d' := fun eq => notCatalog children placed size now (by rw [eq])
    exact Map.erase_other _ ne
  | releaseClaim d' =>
    have ne : d ≠ d' := fun eq => notRelease (by rw [eq])
    exact Map.erase_other _ ne
  | _ =>
    first
    | rfl
    | (simp only [apply]; split <;> rfl)

/-- A claim appears only by `claim`. -/
theorem claim_added {e : Event} {d : Nat} (after : ((apply s e).claims d).isSome = true) :
    (s.claims d).isSome = true ∨ e = .claim d := by
  cases e with
  | claim d' =>
    by_cases same : d = d'
    · exact .inr (by rw [same])
    · exact .inl (by rwa [show (apply s (.claim d')).claims d = s.claims d from
        Map.set_other _ _ same] at after)
  | put d' p =>
    refine .inl ?_
    simp only [apply] at after
    split at after
    · next wrote hc =>
      by_cases same : d = d'
      · rw [same, hc]; rfl
      · simpa [Map.set, same] using after
    · exact after
  | catalog d' children placed size now =>
    refine .inl ?_
    by_cases same : d = d'
    · rw [same] at after
      simp [apply, Map.erase] at after
    · rwa [show (apply s (.catalog d' children placed size now)).claims d = s.claims d from
        Map.erase_other _ same] at after
  | releaseClaim d' =>
    refine .inl ?_
    by_cases same : d = d'
    · rw [same] at after
      simp [apply, Map.erase] at after
    · rwa [show (apply s (.releaseClaim d')).claims d = s.claims d from
        Map.erase_other _ same] at after
  | _ =>
    refine .inl ?_
    first
    | exact after
    | (simp only [apply] at after; split at after <;> exact after)

/-- While a claim exists, the writes it records only grow: no step but the
release or the catalog insert of its digest removes it, and `put` adds to
it. -/
theorem claim_wrote_kept {e : Event} (ok : Allowed s e) {d : Nat} {wrote : List (Nat × Nat)}
    (hc : s.claims d = some wrote) (notRelease : e ≠ .releaseClaim d)
    (notCatalog : ∀ children placed size now, e ≠ .catalog d children placed size now) :
    ∃ wrote', (apply s e).claims d = some wrote' ∧ ∀ x ∈ wrote, x ∈ wrote' := by
  by_cases isClaim : e = .claim d
  · subst isClaim
    simp [Allowed, guard, hc] at ok
  · by_cases isPut : ∃ p, e = .put d p
    · obtain ⟨p, rfl⟩ := isPut
      rw [apply_put hc]
      exact ⟨(p, s.nextVersion) :: wrote, Map.set_same _ _ _,
        fun x hx => List.mem_cons_of_mem _ hx⟩
    · refine ⟨wrote, ?_, fun x hx => hx⟩
      rw [claims_same isClaim (fun p eq => isPut ⟨p, eq⟩) notRelease notCatalog]
      exact hc

/-- A step that leaves the epoch alone takes no claim. -/
theorem quiet_adds_no_claim {e : Event} (quiet : e.bumps = false) {d : Nat}
    (after : ((apply s e).claims d).isSome = true) : (s.claims d).isSome = true := by
  rcases claim_added after with had | rfl
  · exact had
  · cases quiet

/-! ## Rows -/

/-- A row found after a step was there before with the same size,
placements, and edges, or is the row a `catalog` of its digest just
inserted. -/
theorem row_added {e : Event} {d : Nat} {after : Blob} (ha : (apply s e).blobs d = some after) :
    (∃ before, s.blobs d = some before ∧ after.size = before.size ∧
        after.placed = before.placed ∧ after.children = before.children) ∨
      ∃ children placed size now, e = .catalog d children placed size now ∧
        after.size = size ∧ after.placed = placed ∧ after.children = children := by
  have same : ∀ {t : State}, t.blobs = s.blobs → t.blobs d = some after →
      ∃ before, s.blobs d = some before ∧ after.size = before.size ∧
        after.placed = before.placed ∧ after.children = before.children :=
    fun eq h => ⟨after, by rw [← eq]; exact h, rfl, rfl, rfl⟩
  have mapped : ∀ (f : Nat → Blob → Blob), (∀ row, (f d row).size = row.size) →
      (∀ row, (f d row).placed = row.placed) → (∀ row, (f d row).children = row.children) →
      (s.blobs d).map (f d) = some after →
      ∃ before, s.blobs d = some before ∧ after.size = before.size ∧
        after.placed = before.placed ∧ after.children = before.children := by
    intro f size placed children h
    obtain ⟨before, hb, rfl⟩ := map_some h
    exact ⟨before, hb, size before, placed before, children before⟩
  cases e with
  | catalog d' children placed size now =>
    by_cases here : d = d'
    · subst here
      refine .inr ⟨children, placed, size, now, rfl, ?_⟩
      have : after =
          { children, placed, size, lifecycle := .active,
            since := if rooted s.roots d then none else some now } := by
        simpa [apply, Map.set] using ha.symm
      rw [this]
      exact ⟨rfl, rfl, rfl⟩
    · exact .inl (same rfl (by simpa [apply, Map.set, here] using ha))
  | addRoot kind source d' =>
    refine .inl (mapped (clearStamp d') ?_ ?_ ?_ ha) <;>
      (intro row; unfold clearStamp; split <;> rfl)
  | dropRoot kind source d' now =>
    refine .inl (mapped (stampAt d' now _) ?_ ?_ ?_ ha) <;>
      (intro row; unfold stampAt; split <;> rfl)
  | apply r now =>
    refine .inl ?_
    simp only [apply] at ha
    split at ha
    · next run _ =>
      refine mapped (tombstoneIn run.candidates now) ?_ ?_ ?_ ha <;>
        (intro row; unfold tombstoneIn; split <;> rfl)
    · exact same rfl ha
  | dispatch r i =>
    refine .inl ?_
    simp only [apply] at ha
    split at ha
    · next run a _ =>
      refine mapped (markDeleting a.digest) ?_ ?_ ?_ ha <;>
        (intro row; unfold markDeleting; split <;> rfl)
    · exact same rfl ha
  | finalize r =>
    refine .inl ?_
    simp only [apply] at ha
    split at ha
    · obtain ⟨before, hb, _, rfl⟩ := settle_some ha
      exact ⟨before, hb, rfl, rfl, rfl⟩
    · exact same rfl ha
  | _ =>
    refine .inl ?_
    first
    | exact same rfl ha
    | (simp only [apply] at ha; split at ha <;> exact same rfl ha)

/-- A row is still there after a step, with the same size, placements, and
edges, unless the step is the `finalize` that removes it, and then it was
`deleting`. -/
theorem row_kept (inv : Inv s) {e : Event} (ok : Allowed s e) {d : Nat} {before : Blob}
    (hb : s.blobs d = some before) :
    (∃ after, (apply s e).blobs d = some after ∧ after.size = before.size ∧
        after.placed = before.placed ∧ after.children = before.children) ∨
      (∃ r, e = .finalize r) ∧ before.lifecycle = .deleting ∧ (apply s e).blobs d = none := by
  have same : ∀ {t : State}, t.blobs = s.blobs →
      ∃ after, t.blobs d = some after ∧ after.size = before.size ∧
        after.placed = before.placed ∧ after.children = before.children :=
    fun eq => ⟨before, by rw [eq]; exact hb, rfl, rfl, rfl⟩
  have mapped : ∀ (f : Nat → Blob → Blob), (f d before).size = before.size →
      (f d before).placed = before.placed → (f d before).children = before.children →
      ∃ after, (s.blobs d).map (f d) = some after ∧ after.size = before.size ∧
        after.placed = before.placed ∧ after.children = before.children :=
    fun f size placed children => ⟨f d before, by rw [hb]; rfl, size, placed, children⟩
  cases e with
  | catalog d' children placed size now =>
    obtain ⟨_, wrote, hc, _, _⟩ := guard_catalog ok
    have ne : d ≠ d' := by
      intro eq
      rw [eq, inv.store.claim_fresh d' wrote hc] at hb
      cases hb
    exact .inl ⟨before, by simpa [apply, Map.set, ne] using hb, rfl, rfl, rfl⟩
  | addRoot kind source d' =>
    refine .inl (mapped (clearStamp d') ?_ ?_ ?_) <;> (unfold clearStamp; split <;> rfl)
  | dropRoot kind source d' now =>
    refine .inl (mapped (stampAt d' now _) ?_ ?_ ?_) <;> (unfold stampAt; split <;> rfl)
  | apply r now =>
    obtain ⟨_, _, run, hr, _⟩ := guard_apply ok
    rw [apply_apply hr]
    refine .inl (mapped (tombstoneIn run.candidates now) ?_ ?_ ?_) <;>
      (unfold tombstoneIn; split <;> rfl)
  | dispatch r i =>
    obtain ⟨_, run, a, _, ha, _⟩ := guard_dispatch ok
    rw [apply_dispatch ha]
    refine .inl (mapped (markDeleting a.digest) ?_ ?_ ?_) <;>
      (unfold markDeleting; split <;> rfl)
  | finalize r =>
    obtain ⟨_, run, hr, _⟩ := guard_finalize ok
    rw [apply_finalize hr]
    by_cases gone : before.lifecycle = .deleting
    · exact .inr ⟨⟨r, rfl⟩, gone, by simp [settle, hb, gone]⟩
    · exact .inl ⟨_, settle_keeps hb gone, rfl, rfl, rfl⟩
  | _ =>
    refine .inl ?_
    first
    | exact same rfl
    | (simp only [apply]; split <;> exact same rfl)

/-- A step that leaves the epoch alone inserts no row. -/
theorem quiet_adds_no_row {e : Event} (quiet : e.bumps = false) {d : Nat}
    (after : ((apply s e).blobs d).isSome = true) : (s.blobs d).isSome = true := by
  obtain ⟨row, ha⟩ := Option.isSome_iff_exists.mp after
  rcases row_added ha with ⟨before, hb, _⟩ | ⟨children, placed, size, now, rfl, _⟩
  · simp [hb]
  · cases quiet

/-! ## Roots -/

/-- A root appears only by the `addRoot` that names it. -/
theorem root_added {e : Event} {root : Root} (after : root ∈ (apply s e).roots) :
    root ∈ s.roots ∨ e = .addRoot root.kind root.source root.digest := by
  cases e with
  | addRoot kind source d =>
    rcases List.mem_cons.mp after with rfl | old
    · exact .inr rfl
    · exact .inl old
  | dropRoot kind source d now => exact .inl (List.mem_filter.mp after).1
  | apply r now =>
    refine .inl ?_
    simp only [apply] at after
    split at after
    · exact (List.mem_filter.mp after).1
    · exact after
  | _ =>
    refine .inl ?_
    first
    | exact after
    | (simp only [apply] at after; split at after <;> exact after)

/-- A root disappears only by the `dropRoot` that names it, or by a retiring
`apply` that takes a catalog-owned root of one of its candidates. -/
theorem root_kept {e : Event} {root : Root} (before : root ∈ s.roots) :
    root ∈ (apply s e).roots ∨
      (∃ now, e = .dropRoot root.kind root.source root.digest now) ∨
      ∃ r now run, e = .apply r now ∧ s.runs r = some run ∧ run.retire = true ∧
        root.kind.catalogOwned = true ∧ root.digest ∈ run.candidates := by
  cases e with
  | addRoot kind source d => exact .inl (List.mem_cons_of_mem _ before)
  | dropRoot kind source d now =>
    by_cases same : root = ⟨kind, source, d⟩
    · exact .inr (.inl ⟨now, by rw [same]⟩)
    · exact .inl (List.mem_filter.mpr ⟨before, by simpa using same⟩)
  | apply r now =>
    cases hr : s.runs r with
    | none => exact .inl (by simpa [apply, hr] using before)
    | some run =>
      rw [apply_apply hr]
      cases taken : (run.retire && root.kind.catalogOwned &&
          run.candidates.contains root.digest) with
      | true =>
        simp only [Bool.and_eq_true, List.contains_iff_mem] at taken
        exact .inr (.inr ⟨r, now, run, rfl, hr, taken.1.1, taken.1.2, taken.2⟩)
      | false => exact .inl (List.mem_filter.mpr ⟨before, by rw [taken]; rfl⟩)
  | _ =>
    refine .inl ?_
    first
    | exact before
    | (simp only [apply]; split <;> exact before)

/-! ## Objects -/

/-- An object appears only by a write of its key. -/
theorem present_added {e : Event} {p d : Nat} (after : ((apply s e).store p d).isSome = true) :
    (s.store p d).isSome = true ∨ e = .put d p ∨ e = .latePut d p := by
  cases e with
  | put d' p' =>
    by_cases here : p = p' ∧ d = d'
    · exact .inr (.inl (by rw [here.1, here.2]))
    · refine .inl ?_
      simp only [apply] at after
      split at after
      · simpa [setObject, here] using after
      · exact after
  | latePut d' p' =>
    by_cases here : p = p' ∧ d = d'
    · exact .inr (.inr (by rw [here.1, here.2]))
    · exact .inl (by simpa [apply, setObject, here] using after)
  | providerDelete p' d' v =>
    refine .inl ?_
    simp only [apply] at after
    split at after
    · by_cases here : p = p' ∧ d = d'
      · simp [setObject, here] at after
      · simpa [setObject, here] using after
    · exact after
  | _ =>
    refine .inl ?_
    first
    | exact after
    | (simp only [apply] at after; split at after <;> exact after)

/-- An object disappears only by a delete of its key. -/
theorem present_kept {e : Event} {p d : Nat} (before : (s.store p d).isSome = true) :
    ((apply s e).store p d).isSome = true ∨ ∃ v, e = .providerDelete p d v := by
  cases e with
  | put d' p' =>
    refine .inl ?_
    simp only [apply]
    split
    · by_cases here : p = p' ∧ d = d'
      · simp [setObject, here]
      · simpa [setObject, here] using before
    · exact before
  | latePut d' p' =>
    refine .inl ?_
    by_cases here : p = p' ∧ d = d'
    · simp [apply, setObject, here]
    · simpa [apply, setObject, here] using before
  | providerDelete p' d' v =>
    by_cases here : p = p' ∧ d = d'
    · exact .inr ⟨v, by rw [here.1, here.2]⟩
    · refine .inl ?_
      simp only [apply]
      split
      · simpa [setObject, here] using before
      · exact before
  | _ =>
    refine .inl ?_
    first
    | exact before
    | (simp only [apply]; split <;> exact before)

/-- Upload versions only grow. -/
theorem next_mono (e : Event) : s.nextVersion ≤ (apply s e).nextVersion := by
  cases e <;>
    first
    | exact Nat.le_refl _
    | exact Nat.le_succ _
    | (simp only [apply]; split <;> first | exact Nat.le_refl _ | exact Nat.le_succ _)

/-! ## Lifecycle -/

/-- **An active row stops being active only by an apply that re-checked
it.** If a row is active before a step and not active after it, the step is
the apply of a run that lists the digest, and the apply-time check of that
digest passed in that transaction: no root named it, no manifest outside the
run named it, and its grace had elapsed by the applier's reading. No plan,
however old, removes a row without that check passing at the moment of the
apply. -/
theorem inactive_only_by_apply {e : Event} (ok : Allowed s e) {d : Nat} {before after : Blob}
    (hb : s.blobs d = some before) (live : before.lifecycle = .active)
    (ha : (apply s e).blobs d = some after) (dead : after.lifecycle ≠ .active) :
    ∃ r now run, e = .apply r now ∧ s.runs r = some run ∧ d ∈ run.candidates ∧
      collectable s run now d = true := by
  have same : ∀ {t : State}, t.blobs = s.blobs → t.blobs d = some after → False := by
    intro t eq h
    rw [eq, hb] at h
    cases h
    exact dead live
  have mapped : ∀ (f : Nat → Blob → Blob), (f d before).lifecycle = .active →
      (s.blobs d).map (f d) = some after → False := by
    intro f keeps h
    rw [hb] at h
    cases h
    exact dead keeps
  cases e with
  | catalog d' children placed size now =>
    exfalso
    by_cases here : d = d'
    · have : after =
          { children, placed, size, lifecycle := .active,
            since := if rooted s.roots d' then none else some now } := by
        subst here
        simpa [apply, Map.set] using ha.symm
      rw [this] at dead
      exact dead rfl
    · exact same rfl (by simpa [apply, Map.set, here] using ha)
  | addRoot kind source d' =>
    exact (mapped (clearStamp d') (by unfold clearStamp; split <;> exact live) ha).elim
  | dropRoot kind source d' now =>
    exact (mapped (stampAt d' now _) (by unfold stampAt; split <;> exact live) ha).elim
  | apply r now =>
    obtain ⟨_, _, run, hr, _, _, _, _, candidates⟩ := guard_apply ok
    by_cases listed : run.candidates.contains d = true
    · have member := List.contains_iff_mem.mp listed
      exact ⟨r, now, run, rfl, hr, member, candidates d member⟩
    · rw [apply_apply hr] at ha
      exact (mapped (tombstoneIn run.candidates now)
        (by rw [tombstoneIn_out (by simpa using listed)]; exact live) ha).elim
  | dispatch r i =>
    obtain ⟨_, run, a, target, hact, _, htarget, gone, _⟩ := guard_dispatch ok
    rw [apply_dispatch hact] at ha
    have ne : d ≠ a.digest := by
      intro eq
      rw [eq, htarget] at hb
      cases hb
      exact gone live
    exact (mapped (markDeleting a.digest) (by simp [markDeleting, ne, live]) ha).elim
  | finalize r =>
    exfalso
    simp only [apply] at ha
    split at ha
    · obtain ⟨_, _, _, rfl⟩ := settle_some ha
      exact dead rfl
    · exact same rfl ha
  | _ =>
    exfalso
    first
    | exact same rfl ha
    | (simp only [apply] at ha; split at ha <;> exact same rfl ha)

/-! ## Every row names a placement -/

/-- What the guard of `catalog` establishes about the placements: there is
at least one. -/
theorem guard_catalog_placed {d : Nat} {children placed : List Nat} {size now : Nat}
    (ok : guard s (.catalog d children placed size now) = true) : placed ≠ [] := by
  simp only [guard, Bool.and_eq_true] at ok
  obtain ⟨_, rest⟩ := ok
  cases hc : s.claims d with
  | none => simp [hc] at rest
  | some wrote =>
    simp only [hc, Bool.and_eq_true, Bool.not_eq_true', List.isEmpty_eq_false_iff] at rest
    exact rest.2

/-- Every row names at least one placement, so a collection run has an
object to delete for it. -/
def Placed (s : State) : Prop :=
  ∀ d row, s.blobs d = some row → row.placed ≠ []

/-- An empty registry has no row. -/
theorem Placed.initial : Placed State.initial := by
  intro d row h
  cases h

/-- Every step keeps every row on at least one placement. -/
theorem Placed.step {e : Event} (h : Placed s) (ok : Allowed s e) : Placed (apply s e) := by
  intro d after ha
  rcases row_added ha with ⟨before, hb, _, placed, _⟩ | ⟨children, placed, size, now, rfl, _, eq, _⟩
  · rw [placed]
    exact h d before hb
  · rw [eq]
    exact guard_catalog_placed ok

/-- Every row names a placement in every reachable state. -/
theorem Placed.reach {t : State} (run : Star Step s t) (h : Placed s) : Placed t :=
  Star.invariant (inv := Placed) (fun _ _ i st => by obtain ⟨e, ok, rfl⟩ := st; exact i.step ok)
    run h

end Hub.Oci
