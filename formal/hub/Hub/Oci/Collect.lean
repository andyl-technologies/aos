import Hub.Oci.Footprint
import Hub.Oci.Counterexample

/-!
# The OCI registry: collecting a row on every placement

`Hub.Oci.garbage_collectable` shows that an unreferenced row recorded on one
placement can be collected. A registry stores a blob on as many placements as
its topology asks for, so the exit that matters is the general one: an
unreferenced row can be collected with its object gone from *every*
placement the catalog records. `garbage_collectable_all` is that theorem.

## The run

From an unlocked registry holding a row that no root names and no manifest
names:

1. **Plan.** One action per placement of the row, each naming the upload
   version stored there now. The invariant supplies an object at every
   recorded placement (`targets_exist`), so the plan has a version to name.
2. **Apply** at the reading `stamped + grace`, the first at which the row's
   grace has elapsed. The row is tombstoned and the run holds the lock.
3. **Sweep.** For each action that is not finished: record the delete
   request (`dispatch`), let the provider act on it, and record the
   confirmation. `Sweeping` is what stays true between actions, and
   `Sweeping.advance` is one round. A placement listed twice in the row is
   handled like any other: the second action's delete finds nothing, and
   absence is what a confirmation attests.
4. **Finalize.** Every action is confirmed, so the row is `deleting` and is
   removed; the run records the digest in `removed`, which is what the quota
   ledger returns bytes for.

`Collected` is the state reached: no row, no object at any recorded
placement, the lock and the fence free, and the run complete with the digest
recorded as removed.

## Why a row must name a placement

A run removes a row by deleting its objects: a row moves to `deleting` only
when a delete request is recorded for it, and finalize removes only
`deleting` rows. A row recorded on no placement gives a run nothing to
delete. Its plan has no action, its apply tombstones it, and its finalize
restores it. `unplaced_row_is_restored` runs exactly that against the
protocol with a `catalog` that accepts an empty placement list; the row is
active again after the run, and the same holds of every later run. This is
why `catalog` refuses a row with no placement (`Hub.Oci.Refusal.noPlacement`,
`Hub.Oci.Placed`), and why `garbage_collectable_all` can take any row of a
reachable registry.

## Theorems

* `pending_set_confirmed_lt`: recording an unfinished action confirmed
  leaves fewer unfinished actions.
* `set_get_self`, `set_get_other`, `set_set_same`: lookups after one position
  of a list is replaced.
* `delete_hits`, `delete_only_removes`: what a conditional delete does to the
  object it names and to every other object.
* `targets_exist`: every recorded placement of a kept row has an upload
  version a plan can name.
* `Sweeping.advance`: one round of dispatch, delete, and confirm keeps the
  sweep going and leaves fewer unfinished actions.
* `Sweeping.finish`: a sweep with every action confirmed can be finalized.
* `Sweeping.collect`: a sweep can always be carried to the end.
* `garbage_collectable_all`: an unreferenced row can be collected from every
  placement it is recorded on.
* `unplaced_row_refused`, `unplaced_row_is_restored`: the protocol refuses a
  row with no placement, and without that rule such a row survives its own
  collection.
-/

namespace Hub.Oci

/-! ## Lists of actions -/

/-- Recording an unfinished action confirmed leaves fewer unfinished
actions. -/
theorem pending_set_confirmed_lt :
    ∀ (actions : List Action) (i : Nat) (a : Action), actions[i]? = some a →
      a.phase.terminal = false →
      pending (actions.set i { a with phase := .confirmed }) < pending actions
  | [], _, _, found, _ => by simp at found
  | b :: rest, 0, a, found, live => by
    simp only [List.getElem?_cons_zero, Option.some.injEq] at found
    subst found
    simp only [List.set_cons_zero, pending, live]
    simp [ActionPhase.terminal]
  | b :: rest, i + 1, a, found, live => by
    simp only [List.getElem?_cons_succ] at found
    have := pending_set_confirmed_lt rest i a found live
    simp only [List.set_cons_succ, pending]
    omega

/-- The replaced position of a list holds the replacement. -/
theorem set_get_self {α : Type} :
    ∀ (items : List α) (i : Nat) (old new : α), items[i]? = some old →
      (items.set i new)[i]? = some new
  | [], _, _, _, found => by simp at found
  | _ :: _, 0, _, _, _ => rfl
  | _ :: rest, i + 1, old, new, found => by
    simp only [List.getElem?_cons_succ] at found
    simp only [List.set_cons_succ, List.getElem?_cons_succ]
    exact set_get_self rest i old new found

/-- Every other position of a list is as it was. -/
theorem set_get_other {α : Type} :
    ∀ (items : List α) (i j : Nat) (new : α), j ≠ i → (items.set i new)[j]? = items[j]?
  | [], _, _, _, _ => rfl
  | _ :: _, 0, 0, _, ne => absurd rfl ne
  | _ :: _, 0, _ + 1, _, _ => rfl
  | _ :: _, _ + 1, 0, _, _ => rfl
  | _ :: rest, i + 1, j + 1, new, ne => by
    simp only [List.set_cons_succ, List.getElem?_cons_succ]
    exact set_get_other rest i j new (fun eq => ne (by rw [eq]))

/-- Replacing one position twice is replacing it once with the later
value. -/
theorem set_set_same {α : Type} :
    ∀ (items : List α) (i : Nat) (first second : α),
      (items.set i first).set i second = items.set i second
  | [], _, _, _ => rfl
  | _ :: _, 0, _, _ => rfl
  | head :: rest, i + 1, first, second => by
    simp only [List.set_cons_succ]
    rw [set_set_same rest i first second]

/-! ## A conditional delete -/

/-- A conditional delete of an object that is absent, or is the upload the
request names, leaves the key empty. -/
theorem delete_hits {store : Nat → Nat → Option Nat} {p d v : Nat}
    (had : store p d = none ∨ store p d = some v) :
    (if store p d = some v then setObject store p d none else store) p d = none := by
  split
  · simp [setObject]
  · rcases had with gone | there
    · exact gone
    · next miss => exact absurd there miss

/-- A conditional delete creates nothing: every key afterwards is empty or
holds what it held. -/
theorem delete_only_removes (store : Nat → Nat → Option Nat) (p d v p' d' : Nat) :
    (if store p d = some v then setObject store p d none else store) p' d' = none ∨
      (if store p d = some v then setObject store p d none else store) p' d' = store p' d' := by
  split
  · unfold setObject
    by_cases same : p' = p ∧ d' = d
    · exact .inl (by simp [same])
    · exact .inr (by simp [same])
  · exact .inr rfl

/-! ## What a plan can name -/

variable {s : State}

/-- Every recorded placement of a kept row holds an object, so a plan can
name an upload version for each: for any list of the row's placements there
is a list of targets, one per placement and in the same order, each naming
the digest and the version stored there. -/
theorem targets_exist (inv : Inv s) {d : Nat} {row : Blob} (hb : s.blobs d = some row)
    (alive : row.lifecycle ≠ .deleting) :
    ∀ (placements : List Nat), (∀ p ∈ placements, p ∈ row.placed) →
      ∃ targets : List (Nat × Nat × Nat), targets.map (fun target => target.2.1) = placements ∧
        ∀ target ∈ targets, target.1 = d ∧ s.store target.2.1 d = some target.2.2
  | [], _ => ⟨[], rfl, by intro target h; cases h⟩
  | p :: rest, recorded => by
    obtain ⟨w, had, _⟩ := inv.store.kept d row p hb alive (recorded p List.mem_cons_self)
    obtain ⟨targets, same, facts⟩ :=
      targets_exist inv hb alive rest (fun q hq => recorded q (List.mem_cons_of_mem _ hq))
    refine ⟨(d, p, w) :: targets, by simp [same], ?_⟩
    intro target ht
    rcases List.mem_cons.mp ht with rfl | old
    · exact ⟨rfl, had⟩
    · exact facts target old

/-! ## The sweep -/

/-- What stays true while run `r` deletes the objects of digest `d`, between
one action and the next. -/
structure Sweeping (placed : List Nat) (r d : Nat) (u : State) (run : Run) : Prop where
  /-- The run holds the lock. -/
  lock : u.lock = some r
  /-- No deletion holds the fence. -/
  fence : u.fence = none
  /-- The run is stored under its identity. -/
  found : u.runs r = some run
  /-- The digest is the run's only candidate. -/
  only : run.candidates = [d]
  /-- Every action is for the digest and is waiting or confirmed; the object
  at its placement is absent or is the upload the action names; and a
  confirmed action's object is absent. -/
  acts : ∀ a ∈ run.actions, a.digest = d ∧ (a.phase = .waiting ∨ a.phase = .confirmed) ∧
    (u.store a.placement d = none ∨ u.store a.placement d = some a.version) ∧
    (a.phase = .confirmed → u.store a.placement d = none)
  /-- Every recorded placement of the row has an action. -/
  cover : ∀ p ∈ placed, ∃ a ∈ run.actions, a.placement = p
  /-- The row is tombstoned or deleting, and deleting once any action is
  confirmed. -/
  row : ∃ row, u.blobs d = some row ∧ row.lifecycle ≠ .active ∧
    ((∃ a ∈ run.actions, a.phase = .confirmed) → row.lifecycle = .deleting)
  /-- No catalogued manifest names the digest. -/
  orphan : u.parentsAll d (fun _ _ => false) = true

/-- The state a collection of digest `d` by run `r` ends in: no row, no
object at any placement the row recorded, the lock and the fence free, and
the run complete with the digest recorded as removed. -/
def Collected (placed : List Nat) (r d : Nat) (t : State) : Prop :=
  t.blobs d = none ∧ t.lock = none ∧ t.fence = none ∧ (∀ p ∈ placed, t.store p d = none) ∧
    ∃ after, t.runs r = some after ∧ after.phase = .complete ∧ d ∈ after.removed

variable {placed : List Nat} {r d : Nat} {u : State} {run : Run}

/-- **One round of the sweep.** For an action that is not finished, the
delete request is recorded, the provider acts on it, and the confirmation is
recorded. The sweep goes on, with one unfinished action fewer. -/
theorem Sweeping.advance (h : Sweeping placed r d u run) {i : Nat} {a : Action}
    (hi : run.actions[i]? = some a) (live : a.phase.terminal = false) :
    ∃ u' run', Star Step u u' ∧ Sweeping placed r d u' run' ∧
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
  refine ⟨apply u2 (.confirm r i), run', ?_, ?_, pending_set_confirmed_lt run.actions i a hi live⟩
  · exact Star.head ⟨_, ok1, hu1.symm⟩ (Star.head ⟨_, ok2, hu2.symm⟩ (Star.single ⟨_, ok3, rfl⟩))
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

/-- **A sweep with every action finished can be finalized.** The row is
removed, the objects are gone from every recorded placement, the lock is
released, and the run records the digest as removed. -/
theorem Sweeping.finish (h : Sweeping placed r d u run) (some_ : placed ≠ [])
    (zero : pending run.actions = 0) : CanReach Step (Collected placed r d) u := by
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
  refine CanReach.after ⟨.finalize r, ok, rfl⟩ (CanReach.now ?_)
  rw [apply_finalize h.found]
  refine ⟨by simp [settle, hb, deleting], rfl, h.fence, ?_, run.finalized u, by simp [Map.set],
    rfl, ?_⟩
  · intro p hp
    obtain ⟨a, ha, at_⟩ := h.cover p hp
    have absent := (h.acts a ha).2.2.2 (confirmed a ha)
    rw [at_] at absent
    exact absent
  · simp [Run.finalized, h.only, State.lifecycleIs, hb, deleting]

/-- **A sweep can always be carried to the end:** each unfinished action is
dispatched, deleted, and confirmed in turn, and then the run is finalized. -/
theorem Sweeping.collect (some_ : placed ≠ []) :
    ∀ (n : Nat) (u : State) (run : Run), Sweeping placed r d u run → pending run.actions = n →
      CanReach Step (Collected placed r d) u := by
  intro n
  induction n using Nat.strongRecOn with
  | _ n ih =>
    intro u run h count
    by_cases done : n = 0
    · exact h.finish some_ (count.trans done)
    · obtain ⟨i, a, hi, live⟩ := pending_pos run.actions (by omega)
      obtain ⟨u', run', reach, h', fewer⟩ := h.advance hi live
      exact CanReach.extend reach (ih _ (by omega) u' run' h' rfl)

/-! ## Collecting a row from every placement -/

/-- **No permanent garbage, on any number of placements.** A catalogued row
with no root and no manifest naming it, in an unlocked registry, can be
collected from every placement the catalog records it on: some continuation
plans one action per placement, applies when the grace has elapsed,
dispatches, deletes, and confirms each action, and finalizes. Afterwards the
digest has no row and no object at any of those placements, the lock and the
fence are free, and the run is complete and records the digest as removed. -/
theorem garbage_collectable_all (inv : Inv s) (free : s.lock = none) (unfenced : s.fence = none)
    {d r : Nat} {row : Blob} (hb : s.blobs d = some row) (some_ : row.placed ≠ [])
    (unrooted : rooted s.roots d = false)
    (orphan : s.parentsAll d (fun _ _ => false) = true) (fresh : s.runs r = none) :
    CanReach Step (Collected row.placed r d) s := by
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
  refine CanReach.after ⟨_, ok1, rfl⟩ ?_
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
  refine CanReach.after ⟨_, ok2, rfl⟩ ?_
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
  exact Sweeping.collect some_ _ _ _ sweeping rfl

/-! ## A row on no placement -/

/-- The extra step of a `catalog` that accepts a row with no placement: every
other condition of the insert holds, and the row is recorded on nothing. -/
def UnplacedCatalog (s t : State) : Prop :=
  ∃ d children size now, s.unlocked = true ∧ (s.claims d).isSome = true ∧
    (children.all fun c =>
      match s.blobs c with
      | some child => child.lifecycle == .active
      | none => false) = true ∧
    t = apply s (.catalog d children [] size now)

/-- The protocol plus the insert of a row with no placement. -/
def UnplacedStep : State → State → Prop :=
  LaxStep UnplacedCatalog

/-- A pusher claims digest 7 and inserts its row with no placement, at
reading 0. No root names it, so it is stamped unreferenced. -/
def unplaced : State :=
  apply (trace State.initial [.claim 7]).2 (.catalog 7 [] [] 10 0)

/-- The collection of digest 7: a plan with no action, since the row is on no
placement; the apply; and the finalize. -/
def unplacedCollection : List Event :=
  [.plan 1 2 [7] [] false 100, .apply 1 5, .finalize 1]

/-- The protocol refuses the insert, and says why: a row must name a
placement. -/
theorem unplaced_row_refused :
    ¬ Allowed (trace State.initial [.claim 7]).2 (.catalog 7 [] [] 10 0) ∧
      reason (trace State.initial [.claim 7]).2 (.catalog 7 [] [] 10 0) = .noPlacement := by
  decide

/-- **A row on no placement survives its own collection.** With a `catalog`
that accepts an empty placement list, digest 7 is catalogued, unrooted, and
past its grace. A run plans it, applies, and finalizes, every step accepted.
The run has no action, so no delete request is ever recorded, the row never
becomes `deleting`, and finalize makes it active again: the run records it
restored and removed nothing. The row is garbage that no run removes. -/
theorem unplaced_row_is_restored :
    Star UnplacedStep State.initial (trace unplaced unplacedCollection).2 ∧
      (trace unplaced unplacedCollection).1.map (·.toBool) = [true, true, true] ∧
      ((trace unplaced unplacedCollection).2.blobs 7).map (·.lifecycle) = some .active ∧
      ((trace unplaced unplacedCollection).2.runs 1).map (·.restored) = some [7] ∧
      ((trace unplaced unplacedCollection).2.runs 1).map (·.removed) = some [] := by
  refine ⟨?_, by decide, by decide, by decide, by decide⟩
  have first : Star UnplacedStep State.initial (trace State.initial [.claim 7]).2 :=
    Star.lax _ (trace_reaches _ _)
  have lax : UnplacedStep (trace State.initial [.claim 7]).2 unplaced :=
    .inr ⟨7, [], 10, 0, by decide, by decide, by decide, rfl⟩
  exact (first.tail lax).trans (Star.lax _ (trace_reaches _ _))

end Hub.Oci
