import Hub.Oci.Collect

/-!
# Collection of a row, step by step

`Hub.Oci.Collect` proves that a garbage row can be collected from every
placement, as a `CanReach` of the registry protocol. To replay that
collection in a larger machine (the composite of `Hub.Oci.Registry`, where
every mechanism must observe each statement), one needs to know *which*
statements the continuation takes, not only that one exists. This module
restates the three stages of that proof with the statements named:

* `sweep_begins`: `plan` then `apply`, after which the run is a sweep that
  has not started;
* `Sweeping.round`: for one unfinished action, `dispatch`, the provider's
  delete, and `confirm`;
* `Sweeping.last`: `finalize`, after which the row is collected.

The proofs are those of `Hub.Oci.garbage_collectable_all`,
`Hub.Oci.Sweeping.advance`, and `Hub.Oci.Sweeping.finish`; only the
conclusions differ.

## Theorems

* `sweep_begins`: the plan and the apply of a run for one garbage row are
  allowed, and leave a sweep.
* `Sweeping.round`: one round of the sweep, as three named statements.
* `Sweeping.last`: the finalize of a finished sweep is allowed, collects the
  row, and the row it removes is `deleting`.
-/

namespace Hub.Oci

variable {s : State}

variable {placed : List Nat} {r d : Nat} {u : State} {run : Run}

/-- **One round of the sweep, statement by statement.** For an action that
is not finished, the `dispatch`, the provider's delete, and the `confirm` are
allowed in turn, and the sweep goes on with one unfinished action fewer. -/
theorem Sweeping.round (h : Sweeping placed r d u run) {i : Nat} {a : Action}
    (hi : run.actions[i]? = some a) (live : a.phase.terminal = false) :
    ∃ run',
      Allowed u (.dispatch r i) ∧
      Allowed (apply u (.dispatch r i)) (.providerDelete a.placement a.digest a.version) ∧
      Allowed (apply (apply u (.dispatch r i)) (.providerDelete a.placement a.digest a.version))
        (.confirm r i) ∧
      Sweeping placed r d
        (apply (apply (apply u (.dispatch r i))
          (.providerDelete a.placement a.digest a.version)) (.confirm r i)) run' ∧
      pending run'.actions < pending run.actions := by
  have member : a ∈ run.actions := List.mem_of_getElem? hi
  obtain ⟨isD, phase, stored, _⟩ := h.acts a member
  have waiting : a.phase = .waiting := by
    rcases phase with w | c
    · exact w
    · rw [c] at live
      cases live
  have ha : u.action r i = some (run, a) := State.action_eq.mpr ⟨h.found, hi⟩
  obtain ⟨row, hb, dead, _⟩ := h.row
  have parents := parentsAll_mono h.orphan
    (test' := fun _ parent => parent.lifecycle == .deleting) (fun _ _ x => by cases x)
  -- Record the request.
  have ok1 : Allowed u (.dispatch r i) := by
    have hb' : u.blobs a.digest = some row := by rw [isD]; exact hb
    have parents' : u.parentsAll a.digest (fun _ parent => parent.lifecycle == .deleting) =
        true := by rw [isD]; exact parents
    simp [Allowed, guard, h.lock, ha, waiting, hb', dead, parents']
  have e1 := apply_dispatch ha
  have lock1 : (apply u (.dispatch r i)).lock = some r := by rw [e1]; exact h.lock
  have fence1 : (apply u (.dispatch r i)).fence = none := by rw [e1]; exact h.fence
  have store1 : (apply u (.dispatch r i)).store = u.store := by rw [e1]
  have known1 : (apply u (.dispatch r i)).known = u.known := by rw [e1]
  have blobs1 : ∀ m, (apply u (.dispatch r i)).blobs m =
      (u.blobs m).map (markDeleting a.digest m) := by
    intro m
    rw [e1]
  have runs1 : (apply u (.dispatch r i)).runs r = some (run.setPhase i a .sent) := by
    rw [e1]
    simp [Map.set]
  have intent1 : (⟨a.placement, a.digest, a.version⟩ : Intent) ∈
      (apply u (.dispatch r i)).intents := by
    rw [e1]
    exact List.mem_cons_self
  generalize hu1 : apply u (.dispatch r i) = u1 at *
  -- The provider acts on it.
  have ok2 : Allowed u1 (.providerDelete a.placement a.digest a.version) := by
    simpa [Allowed, guard] using intent1
  have store2 : (apply u1 (.providerDelete a.placement a.digest a.version)).store =
      if u.store a.placement a.digest = some a.version
      then setObject u.store a.placement a.digest none else u.store := by
    show (if u1.store a.placement a.digest = some a.version
      then setObject u1.store a.placement a.digest none else u1.store) = _
    rw [store1]
  have lock2 : (apply u1 (.providerDelete a.placement a.digest a.version)).lock = some r := lock1
  have fence2 : (apply u1 (.providerDelete a.placement a.digest a.version)).fence = none := fence1
  have known2 : (apply u1 (.providerDelete a.placement a.digest a.version)).known = u.known :=
    known1
  have blobs2 : ∀ m, (apply u1 (.providerDelete a.placement a.digest a.version)).blobs m =
      (u.blobs m).map (markDeleting a.digest m) := blobs1
  have runs2 : (apply u1 (.providerDelete a.placement a.digest a.version)).runs r =
      some (run.setPhase i a .sent) := runs1
  generalize hu2 : apply u1 (.providerDelete a.placement a.digest a.version) = u2 at *
  have gone2 : u2.store a.placement a.digest = none := by
    rw [store2]
    exact delete_hits (by rw [isD]; exact stored)
  have kept2 : ∀ p', u2.store p' d = none ∨ u2.store p' d = u.store p' d := by
    intro p'
    rw [store2]
    exact delete_only_removes u.store a.placement a.digest a.version p' d
  -- Record the confirmation.
  have ha2 : u2.action r i = some (run.setPhase i a .sent, { a with phase := .sent }) :=
    State.action_eq.mpr ⟨runs2, set_get_self run.actions i a _ hi⟩
  have ok3 : Allowed u2 (.confirm r i) := by
    simp [Allowed, guard, lock2, ha2, gone2]
  have e3 := apply_confirm ha2
  let done : Action := { a with phase := .confirmed }
  let run' : Run := { run with actions := run.actions.set i done }
  have same : (run.setPhase i a .sent).setPhase i { a with phase := .sent } .confirmed = run' := by
    show ({ run with actions := (run.actions.set i { a with phase := .sent }).set i done } : Run) =
      run'
    rw [set_set_same]
  have lock3 : (apply u2 (.confirm r i)).lock = some r := by rw [e3]; exact lock2
  have fence3 : (apply u2 (.confirm r i)).fence = none := by rw [e3]; exact fence2
  have store3 : (apply u2 (.confirm r i)).store = u2.store := by rw [e3]
  have known3 : (apply u2 (.confirm r i)).known = u.known := by rw [e3]; exact known2
  have blobs3 : ∀ m, (apply u2 (.confirm r i)).blobs m =
      (u.blobs m).map (markDeleting a.digest m) := by
    intro m
    rw [e3]
    exact blobs2 m
  have runs3 : (apply u2 (.confirm r i)).runs r = some run' := by
    rw [e3, same]
    simp [Map.set]
  refine ⟨run', ok1, ok2, ok3, ?_, pending_set_confirmed_lt run.actions i a hi live⟩
  · have rowAfter : (apply u2 (.confirm r i)).blobs d = some (markDeleting a.digest d row) := by
      rw [blobs3 d, hb]
      rfl
    have deleting : (markDeleting a.digest d row).lifecycle = .deleting := by
      simp [markDeleting, isD]
    refine ⟨lock3, fence3, runs3, h.only, ?_, ?_, ⟨_, rowAfter, ?_, fun _ => deleting⟩, ?_⟩
    · intro b hbm
      rw [store3]
      rcases List.mem_or_eq_of_mem_set hbm with old | rfl
      · obtain ⟨bd, bphase, bstored, bdone⟩ := h.acts b old
        refine ⟨bd, bphase, ?_, ?_⟩
        · rcases kept2 b.placement with none | eq
          · exact .inl none
          · rw [eq]; exact bstored
        · intro confirmed
          rcases kept2 b.placement with none | eq
          · exact none
          · rw [eq]; exact bdone confirmed
      · refine ⟨isD, .inr rfl, .inl ?_, fun _ => ?_⟩ <;>
          (show u2.store a.placement d = none; rw [← isD]; exact gone2)
    · intro p hp
      obtain ⟨b, old, at_⟩ := h.cover p hp
      obtain ⟨j, hj⟩ := List.getElem?_of_mem old
      by_cases here : j = i
      · subst here
        have isA : b = a := Option.some.inj (hj.symm.trans hi)
        refine ⟨done, List.mem_of_getElem? (set_get_self run.actions j a done hi), ?_⟩
        rw [← at_, isA]
      · exact ⟨b, List.mem_of_getElem? ((set_get_other run.actions i j done here).trans hj), at_⟩
    · rw [deleting]
      decide
    · refine parentsAll_rewrite (s := u) (f := markDeleting a.digest) blobs3 ?_ known3 h.orphan _
      intro m parent
      unfold markDeleting
      split <;> rfl

/-- **The finalize of a finished sweep.** It is allowed, the state after it
is collected, and the row it removes was `deleting`. -/
theorem Sweeping.last (h : Sweeping placed r d u run) (some_ : placed ≠ [])
    (zero : pending run.actions = 0) :
    Allowed u (.finalize r) ∧ Collected placed r d (apply u (.finalize r)) ∧
      ∃ row, u.blobs d = some row ∧ row.lifecycle = .deleting := by
  have terminal := pending_zero run.actions zero
  have confirmed : ∀ a ∈ run.actions, a.phase = .confirmed := by
    intro a ha
    have done := List.all_eq_true.mp terminal a ha
    rcases (h.acts a ha).2.1 with w | c
    · rw [w] at done
      cases done
    · exact c
  have ok : Allowed u (.finalize r) := by
    simp only [Allowed, guard, h.lock, h.found, beq_self_eq_true, Bool.true_and]
    exact terminal
  obtain ⟨p0, hp0⟩ := List.exists_mem_of_ne_nil placed some_
  obtain ⟨a0, ha0, _⟩ := h.cover p0 hp0
  obtain ⟨row, hb, _, gone⟩ := h.row
  have deleting : row.lifecycle = .deleting := gone ⟨a0, ha0, confirmed a0 ha0⟩
  refine ⟨ok, ?_, row, hb, deleting⟩
  rw [apply_finalize h.found]
  refine ⟨by simp [settle, hb, deleting], rfl, h.fence, ?_, run.finalized u, by simp [Map.set],
    rfl, ?_⟩
  · intro p hp
    obtain ⟨a, ha, at_⟩ := h.cover p hp
    have absent := (h.acts a ha).2.2.2 (confirmed a ha)
    rw [at_] at absent
    exact absent
  · simp [Run.finalized, h.only, State.lifecycleIs, hb, deleting]

/-- **The plan and the apply that begin a sweep.** For a catalogued row with
no root and no manifest naming it, in an unlocked and unfenced registry, a
plan with one action per placement and its apply after the grace are allowed
in turn, and the applied run is a sweep that has not started. -/
theorem sweep_begins (inv : Inv s) (free : s.lock = none) (unfenced : s.fence = none)
    {d r : Nat} {row : Blob} (hb : s.blobs d = some row)
    (unrooted : rooted s.roots d = false)
    (orphan : s.parentsAll d (fun _ _ => false) = true) (fresh : s.runs r = none) :
    ∃ targets now deadline run,
      Allowed s (.plan r s.epoch [d] targets false deadline) ∧
      Allowed (apply s (.plan r s.epoch [d] targets false deadline)) (.apply r now) ∧
      Sweeping row.placed r d
        (apply (apply s (.plan r s.epoch [d] targets false deadline)) (.apply r now)) run := by
  have live := inv.tomb.all_active free hb
  obtain ⟨targets, placements, facts⟩ :=
    targets_exist inv hb (by rw [live]; decide) row.placed (fun _ hp => hp)
  obtain ⟨stamped, hsince⟩ :=
    Option.isSome_iff_exists.mp (inv.grace.unrooted_stamped d row hb unrooted)
  -- Plan.
  have issued : (targets.all fun target => decide (target.2.2 < s.nextVersion)) = true :=
    List.all_eq_true.mpr fun target ht =>
      decide_eq_true (inv.store.store_issued _ _ _ (facts target ht).2)
  have ok1 : Allowed s (.plan r s.epoch [d] targets false (stamped + s.grace + 1)) := by
    simp [Allowed, guard, State.unlocked, free, unfenced, fresh, issued]
  generalize h1 : apply s (.plan r s.epoch [d] targets false (stamped + s.grace + 1)) = s1
  have hr1 : s1.runs r =
      some (Run.planned s.epoch [d] targets false (stamped + s.grace + 1)) := by
    rw [← h1]
    simp [apply, Map.set]
  have same1 : s1.blobs = s.blobs ∧ s1.roots = s.roots ∧ s1.known = s.known ∧
      s1.grace = s.grace ∧ s1.lock = s.lock ∧ s1.fence = s.fence ∧ s1.epoch = s.epoch ∧
      s1.store = s.store := by
    rw [← h1]
    exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩
  obtain ⟨blobs1, roots1, known1, grace1, lock1, fence1, epoch1, store1⟩ := same1
  -- Every placement of the row has an action.
  have cover : ∀ p ∈ row.placed, ∃ a ∈
      (Run.planned s.epoch [d] targets false (stamped + s.grace + 1)).actions,
      a.placement = p ∧ a.digest = d := by
    intro p hp
    rw [← placements] at hp
    obtain ⟨target, ht, at_⟩ := List.mem_map.mp hp
    exact ⟨⟨target.1, target.2.1, target.2.2, .waiting⟩, List.mem_map.mpr ⟨target, ht, rfl⟩, at_,
      (facts target ht).1⟩
  -- Apply.
  have ok2 : Allowed s1 (.apply r (stamped + s.grace)) := by
    refine guard_apply_iff.mpr ⟨lock1.trans free, fence1.trans unfenced, _, hr1, rfl,
      epoch1.symm, Nat.lt_succ_self _, (fun h => by cases h), ?_⟩
    intro c hc
    have isD : c = d := by simpa [Run.planned] using hc
    subst isD
    refine collectable_iff.mpr ⟨row, by rw [blobs1]; exact hb, live, ?_, ?_, ?_, ?_⟩
    · unfold unrootedFor
      rw [roots1]
      refine List.all_eq_true.mpr fun root hroot => ?_
      have ne : root.digest ≠ c := fun eq => by
        rw [rooted_iff.mpr ⟨root, hroot, eq⟩] at unrooted
        cases unrooted
      simp [ne]
    · unfold parentsIn State.parentsAll
      rw [known1, blobs1]
      exact parentsAll_mono orphan (fun _ _ h => by cases h)
    · simp [graceOk, hsince, grace1, Run.planned]
    · unfold covered
      refine List.all_eq_true.mpr fun p hp => List.any_eq_true.mpr ?_
      obtain ⟨a, ha, at_, isC⟩ := cover p hp
      exact ⟨a, ha, by simp [at_, isC]⟩
  -- The applied run is a sweep that has not started.
  have e2 := apply_apply (s := s1) (now := stamped + s.grace) hr1
  have blobs2 : ∀ m, (apply s1 (.apply r (stamped + s.grace))).blobs m =
      (s.blobs m).map (tombstoneIn [d] (stamped + s.grace) m) := by
    intro m
    rw [e2]
    show (s1.blobs m).map _ = _
    rw [blobs1]
    rfl
  have sweeping : Sweeping row.placed r d (apply s1 (.apply r (stamped + s.grace)))
      { Run.planned s.epoch [d] targets false (stamped + s.grace + 1) with
        phase := .applying } := by
    refine ⟨(congrArg State.lock e2).trans rfl,
      ((congrArg State.fence e2).trans fence1).trans unfenced, by rw [e2]; simp [Map.set], rfl,
      ?_, ?_, ⟨tombstoneIn [d] (stamped + s.grace) d row, by rw [blobs2 d, hb]; rfl, ?_, ?_⟩, ?_⟩
    · intro a ha
      obtain ⟨target, ht, rfl⟩ := List.mem_map.mp ha
      have store2 : (apply s1 (.apply r (stamped + s.grace))).store = s.store :=
        ((congrArg State.store e2).trans rfl).trans store1
      rw [store2]
      exact ⟨(facts target ht).1, .inl rfl, .inr (facts target ht).2, fun h => by cases h⟩
    · intro p hp
      obtain ⟨a, ha, at_, _⟩ := cover p hp
      exact ⟨a, ha, at_⟩
    · simp [tombstoneIn]
    · rintro ⟨a, ha, confirmed⟩
      obtain ⟨target, _, rfl⟩ := List.mem_map.mp ha
      cases confirmed
    · refine parentsAll_rewrite (s := s) (f := tombstoneIn [d] (stamped + s.grace)) blobs2 ?_ ?_
        orphan _
      · intro m parent
        unfold tombstoneIn
        split <;> rfl
      · exact (congrArg State.known e2).trans known1
  subst h1
  exact ⟨targets, _, _, _, ok1, ok2, sweeping⟩

end Hub.Oci
