import Hub.Oci.CollectTrail
import Hub.Oci.RefineActionsRow

/-!
# The confirming path of a collection run

`Hub.Oci.Liveness.applying_can_complete` shows that a run holding the lock
can always finish: every unfinished action is recorded dead and the run is
finalized. That exit needs nothing from the provider, and it is the one that
must always exist. It is not the exit a healthy run takes. A healthy run
deletes: each action's request is recorded (`dispatch`), the provider acts
on it, the worker records the provider's answer (`confirm`), and the
finalize then removes rows whose objects are gone, leaving nothing behind
for a repair.

This module says when that second exit exists and proves that it does.

## When a run can confirm every action

The registry does not let every run confirm. Three things can make an action
impossible to confirm, and each is permanent or outside the worker's control:

* **The action is dead.** `giveUp` is terminal: no step of the registry
  moves an action out of `dead` (`dead_stays_dead`, `dead_never_confirmed`).
  The finalize records the object as leaked and `Hub.Oci.Repair` removes it.
* **The target is stale.** The delete names the upload version the plan
  observed. A write that lands after the plan stores a newer version; the
  provider's conditional delete then leaves the object (`stale_delete_misses`)
  and `confirm`, which needs the object absent, is refused
  (`stale_target_unconfirmable`). The worker can only give the action up.
* **A manifest is in the way.** `dispatch` is refused while a catalogued
  manifest naming the digest has no delete request recorded: a manifest goes
  before what it names. A plan that lists a layer and not its manifest, or a
  manifest whose own actions were all given up before any request was
  recorded, leaves the layer's action waiting for ever.

`Orderly r u run` is the absence of all three, for the run that holds the
lock: no action is dead; every unconfirmed action's object is absent or is
the upload the action names, and a confirmed action's object is absent;
every `sent` action's request is recorded; and every `waiting` action's row
is tombstoned or deleting, with each catalogued manifest naming its digest
either `deleting` already or the target of a `waiting` action at an earlier
position of the plan. The last condition is a rule for planners: **list a
manifest before what it names**. A worker that takes the actions in plan
order then never meets the `parentKept` refusal.

A run planned for one unreferenced digest by `Hub.Oci.sweep_begins` is
orderly (`Sweeping.orderly`), so the conditions can be met.

## The path

`Orderly.dispatch`, `Orderly.delete`, and `Orderly.confirm` are the three
statements of one action, each allowed and each keeping the run orderly, so
a composite of mechanisms can replay them one transaction at a time.
`first_unconfirmed` picks the action: the first one in plan order that is
not confirmed. `Orderly.last` is the finalize: it is allowed, the run is
`complete`, the lock is free, every action is `confirmed`, no action's
object remains, and the run records no leak. `Orderly.confirms` puts them
together as a `CanReach` of the registry protocol.

## What backs each guard

Nothing new is guarded here. The statements are those of `Hub.Oci.Gc`, whose
guards compare the lock on the registry's state row and compare and swap the
action's phase (`Hub.Oci.guards`).

## Assumptions

None beyond those of `Hub.Oci.Gc`: a conditional delete removes the object
only if it is still the upload named, and an absent object is what the
provider's answer attests when the worker records `confirm`.

## Theorems

* `pending_set_sent`: recording a request leaves the number of unfinished
  actions as it was.
* `set_at`: a position of a list after one replacement holds the replacement
  or what it held.
* `first_unconfirmed`: a run with an unfinished action and no dead one has a
  first action that is not confirmed.
* `Orderly.dispatch`, `Orderly.delete`, `Orderly.confirm`: the three
  statements of one action are allowed in turn and keep the run orderly.
* `Orderly.settle`: a `sent` action is deleted and confirmed.
* `Orderly.round`: the first unconfirmed action is confirmed, leaving one
  unfinished action fewer.
* `Orderly.last`: the finalize of a run with every action confirmed.
* `Orderly.confirms_from`, `Orderly.confirms`: an orderly run can complete
  with every action confirmed and nothing leaked.
* `Sweeping.orderly`: a collector's run for one unreferenced digest is
  orderly.
* `dead_stays_dead`, `dead_never_confirmed`: a dead action stays dead.
* `stale_delete_misses`, `present_blocks_confirm`,
  `stale_target_unconfirmable`: an action whose object was rewritten after
  the plan cannot be confirmed.
-/

namespace Hub.Oci

/-! ## Lists of actions -/

/-- Recording the delete request of an unfinished action leaves the number
of unfinished actions as it was. -/
theorem pending_set_sent :
    ∀ (actions : List Action) (i : Nat) (a : Action), actions[i]? = some a →
      a.phase.terminal = false →
      pending (actions.set i { a with phase := .sent }) = pending actions
  | [], _, _, found, _ => by simp at found
  | b :: rest, 0, a, found, live => by
    simp only [List.getElem?_cons_zero, Option.some.injEq] at found
    subst found
    simp only [List.set_cons_zero, pending, live]
    simp [ActionPhase.terminal]
  | b :: rest, i + 1, a, found, live => by
    simp only [List.getElem?_cons_succ] at found
    have := pending_set_sent rest i a found live
    simp only [List.set_cons_succ, pending]
    omega

/-- A position of a list after one replacement holds the replacement, or
what it held before. -/
theorem set_at {α : Type} {items : List α} {i k : Nat} {old new found : α}
    (hi : items[i]? = some old) (hk : (items.set i new)[k]? = some found) :
    (k = i ∧ found = new) ∨ (k ≠ i ∧ items[k]? = some found) := by
  by_cases same : k = i
  · subst same
    rw [set_get_self items k old new hi] at hk
    exact .inl ⟨rfl, (Option.some.inj hk).symm⟩
  · rw [set_get_other items i k new same] at hk
    exact .inr ⟨same, hk⟩

/-- A list with an unfinished action and no dead one has a first action that
is not confirmed: it is unfinished, and every action before it is
confirmed. -/
theorem first_unconfirmed :
    ∀ (actions : List Action), 0 < pending actions → (∀ a ∈ actions, a.phase ≠ .dead) →
      ∃ (i : Nat) (a : Action), actions[i]? = some a ∧ a.phase.terminal = false ∧
        ∀ (j : Nat) (b : Action), j < i → actions[j]? = some b → b.phase = .confirmed
  | [], pos, _ => by simp [pending] at pos
  | a :: rest, pos, alive => by
    cases live : a.phase.terminal
    · exact ⟨0, a, rfl, live, fun j b lt _ => absurd lt (Nat.not_lt_zero j)⟩
    · have confirmed : a.phase = .confirmed := by
        rcases (ActionPhase.terminal_iff a.phase).mp live with c | dead
        · exact c
        · exact absurd dead (alive a List.mem_cons_self)
      simp only [pending, live, ite_true, Nat.zero_add] at pos
      obtain ⟨i, b, found, open_, before⟩ :=
        first_unconfirmed rest pos (fun c hc => alive c (List.mem_cons_of_mem _ hc))
      refine ⟨i + 1, b, by rw [List.getElem?_cons_succ]; exact found, open_, ?_⟩
      intro j c lt hj
      cases j with
      | zero =>
        simp only [List.getElem?_cons_zero, Option.some.injEq] at hj
        rw [← hj]
        exact confirmed
      | succ j =>
        rw [List.getElem?_cons_succ] at hj
        exact before j c (by omega) hj

/-! ## An orderly run -/

/-- Every catalogued manifest naming digest `d` either has its delete
request recorded already, or is the target of a `waiting` action listed
before position `i`: the plan lists a manifest before what it names. -/
def ParentsFirst (u : State) (run : Run) (i d : Nat) : Prop :=
  ∀ m ∈ u.known, ∀ parent, u.blobs m = some parent → d ∈ parent.children →
    parent.lifecycle = .deleting ∨
      ∃ (j : Nat) (b : Action), j < i ∧ run.actions[j]? = some b ∧ b.digest = m ∧
        b.phase = .waiting

/-- A run that holds the lock and can confirm every one of its actions. -/
structure Orderly (r : Nat) (u : State) (run : Run) : Prop where
  /-- The run holds the lock. -/
  lock : u.lock = some r
  /-- The run is stored under its identity. -/
  found : u.runs r = some run
  /-- No action was given up. -/
  alive : ∀ (i : Nat) (a : Action), run.actions[i]? = some a → a.phase ≠ .dead
  /-- Every action's object is absent, or the action is not yet confirmed and
  the object is still the upload the action names: no write landed on it
  after the plan. -/
  target : ∀ (i : Nat) (a : Action), run.actions[i]? = some a →
    u.store a.placement a.digest = none ∨
      (a.phase ≠ .confirmed ∧ u.store a.placement a.digest = some a.version)
  /-- The delete request of every `sent` action is recorded. -/
  recorded : ∀ (i : Nat) (a : Action), run.actions[i]? = some a → a.phase = .sent →
    (⟨a.placement, a.digest, a.version⟩ : Intent) ∈ u.intents
  /-- Every `waiting` action's row is tombstoned or deleting, and the plan
  lists the manifests naming its digest before it. -/
  ready : ∀ (i : Nat) (a : Action), run.actions[i]? = some a → a.phase = .waiting →
    (∃ row, u.blobs a.digest = some row ∧ row.lifecycle ≠ .active) ∧
      ParentsFirst u run i a.digest

/-- Where the confirming path ends: the lock is free, the run is complete
and records no leak, every action is confirmed, and no action's object
remains. -/
def Confirmed (r : Nat) (t : State) : Prop :=
  t.lock = none ∧ ∃ after, t.runs r = some after ∧ after.phase = .complete ∧
    after.leaked = [] ∧
    ∀ a ∈ after.actions, a.phase = .confirmed ∧ t.store a.placement a.digest = none

variable {r : Nat} {u : State} {run : Run}

/-! ## The three statements of one action -/

/-- **The delete request of a waiting action can be recorded** once no
earlier action is waiting, and the run stays orderly. -/
theorem Orderly.dispatch (h : Orderly r u run) {i : Nat} {a : Action}
    (hi : run.actions[i]? = some a) (waiting : a.phase = .waiting)
    (first : ∀ (j : Nat) (b : Action), j < i → run.actions[j]? = some b → b.phase ≠ .waiting) :
    Allowed u (.dispatch r i) ∧
      Orderly r (apply u (.dispatch r i)) (run.setPhase i a .sent) := by
  have ha : u.action r i = some (run, a) := State.action_eq.mpr ⟨h.found, hi⟩
  obtain ⟨⟨row, hb, dead⟩, parents⟩ := h.ready i a hi waiting
  have scanned : u.parentsAll a.digest (fun _ parent => parent.lifecycle == .deleting) =
      true := by
    unfold State.parentsAll
    refine List.all_eq_true.mpr fun m hm => ?_
    cases hsm : u.blobs m with
    | none => rfl
    | some parent =>
      by_cases hc : a.digest ∈ parent.children
      · rcases parents m hm parent hsm hc with deleting | ⟨j, b, lt, hj, _, bw⟩
        · simp [deleting]
        · exact absurd bw (first j b lt hj)
      · simp [hc]
  have ok : Allowed u (.dispatch r i) := by
    simp [Allowed, guard, h.lock, ha, waiting, hb, dead, scanned]
  refine ⟨ok, ?_⟩
  rw [apply_dispatch ha]
  refine ⟨h.lock, Map.set_same _ _ _, ?_, ?_, ?_, ?_⟩
  · intro k b hk
    rcases set_at hi hk with ⟨_, rfl⟩ | ⟨_, old⟩
    · intro is
      cases is
    · exact h.alive k b old
  · intro k b hk
    rcases set_at hi hk with ⟨_, rfl⟩ | ⟨_, old⟩
    · rcases h.target i a hi with gone | ⟨_, there⟩
      · exact .inl gone
      · exact .inr ⟨(by intro is; cases is), there⟩
    · exact h.target k b old
  · intro k b hk sent
    rcases set_at hi hk with ⟨_, rfl⟩ | ⟨_, old⟩
    · exact List.mem_cons_self
    · exact List.mem_cons_of_mem _ (h.recorded k b old sent)
  · intro k b hk bw
    rcases set_at hi hk with ⟨_, rfl⟩ | ⟨other, old⟩
    · cases bw
    · obtain ⟨⟨rowb, hbb, nb⟩, par⟩ := h.ready k b old bw
      refine ⟨⟨markDeleting a.digest b.digest rowb, ?_, ?_⟩, ?_⟩
      · show (u.blobs b.digest).map (markDeleting a.digest b.digest) = _
        rw [hbb]
        rfl
      · unfold markDeleting
        split
        · intro is
          cases is
        · exact nb
      · intro m hm parent' hp' hc
        have hp'' : (u.blobs m).map (markDeleting a.digest m) = some parent' := hp'
        cases hsm : u.blobs m with
        | none =>
          rw [hsm] at hp''
          cases hp''
        | some parent =>
          rw [hsm] at hp''
          have eq : parent' = markDeleting a.digest m parent := (Option.some.inj hp'').symm
          subst eq
          have hc' : b.digest ∈ parent.children := by
            unfold markDeleting at hc
            split at hc <;> exact hc
          rcases par m hm parent hsm hc' with deleting | ⟨j, c, lt, hj, cd, cw⟩
          · refine .inl ?_
            unfold markDeleting
            split
            · rfl
            · exact deleting
          · by_cases same : j = i
            · subst same
              have isA : c = a := Option.some.inj (hj.symm.trans hi)
              subst isA
              refine .inl ?_
              simp only [markDeleting, cd.symm, ite_true]
            · exact .inr ⟨j, c, lt, (set_get_other run.actions i j _ same).trans hj, cd, cw⟩

/-- **The provider can act on the recorded request of a `sent` action**: the
object at its placement is absent afterwards, and the run stays orderly. -/
theorem Orderly.delete (h : Orderly r u run) {i : Nat} {a : Action}
    (hi : run.actions[i]? = some a) (sent : a.phase = .sent) :
    Allowed u (.providerDelete a.placement a.digest a.version) ∧
      Orderly r (apply u (.providerDelete a.placement a.digest a.version)) run ∧
      (apply u (.providerDelete a.placement a.digest a.version)).store a.placement a.digest =
        none := by
  have ok : Allowed u (.providerDelete a.placement a.digest a.version) := by
    simpa [Allowed, guard] using h.recorded i a hi sent
  have had : u.store a.placement a.digest = none ∨
      u.store a.placement a.digest = some a.version :=
    (h.target i a hi).imp id fun there => there.2
  refine ⟨ok, ⟨h.lock, h.found, h.alive, ?_, h.recorded, h.ready⟩, delete_hits had⟩
  intro k b hk
  show (if u.store a.placement a.digest = some a.version
      then setObject u.store a.placement a.digest none else u.store) b.placement b.digest = none ∨
    (b.phase ≠ .confirmed ∧
      (if u.store a.placement a.digest = some a.version
        then setObject u.store a.placement a.digest none else u.store) b.placement b.digest =
          some b.version)
  rcases delete_only_removes u.store a.placement a.digest a.version b.placement b.digest with
    gone | same
  · exact .inl gone
  · rw [same]
    exact h.target k b hk

/-- **The confirmation of a `sent` action whose object is absent can be
recorded**, and the run stays orderly. -/
theorem Orderly.confirm (h : Orderly r u run) {i : Nat} {a : Action}
    (hi : run.actions[i]? = some a) (sent : a.phase = .sent)
    (gone : u.store a.placement a.digest = none) :
    Allowed u (.confirm r i) ∧
      Orderly r (apply u (.confirm r i)) (run.setPhase i a .confirmed) := by
  have ha : u.action r i = some (run, a) := State.action_eq.mpr ⟨h.found, hi⟩
  have ok : Allowed u (.confirm r i) := by
    simp [Allowed, guard, h.lock, ha, sent, gone]
  refine ⟨ok, ?_⟩
  rw [apply_confirm ha]
  refine ⟨h.lock, Map.set_same _ _ _, ?_, ?_, ?_, ?_⟩
  · intro k b hk
    rcases set_at hi hk with ⟨_, rfl⟩ | ⟨_, old⟩
    · intro is
      cases is
    · exact h.alive k b old
  · intro k b hk
    rcases set_at hi hk with ⟨_, rfl⟩ | ⟨_, old⟩
    · exact .inl gone
    · exact h.target k b old
  · intro k b hk bs
    rcases set_at hi hk with ⟨_, rfl⟩ | ⟨_, old⟩
    · cases bs
    · exact h.recorded k b old bs
  · intro k b hk bw
    rcases set_at hi hk with ⟨_, rfl⟩ | ⟨_, old⟩
    · cases bw
    · obtain ⟨row, par⟩ := h.ready k b old bw
      refine ⟨row, ?_⟩
      intro m hm parent hp hc
      rcases par m hm parent hp hc with deleting | ⟨j, c, lt, hj, cd, cw⟩
      · exact .inl deleting
      · have other : j ≠ i := by
          intro same
          subst same
          have isA : c = a := Option.some.inj (hj.symm.trans hi)
          rw [isA, sent] at cw
          cases cw
        exact .inr ⟨j, c, lt, (set_get_other run.actions i j _ other).trans hj, cd, cw⟩

/-! ## One action, and the whole run -/

/-- **A `sent` action can be confirmed**: the provider acts on its request
and the worker records the answer. -/
theorem Orderly.settle (h : Orderly r u run) {i : Nat} {a : Action}
    (hi : run.actions[i]? = some a) (sent : a.phase = .sent) :
    ∃ t, Star Step u t ∧ Orderly r t (run.setPhase i a .confirmed) := by
  obtain ⟨ok1, h1, gone⟩ := h.delete hi sent
  obtain ⟨ok2, h2⟩ := h1.confirm hi sent gone
  exact ⟨_, Star.head ⟨_, ok1, rfl⟩ (Star.single ⟨_, ok2, rfl⟩), h2⟩

/-- **One round of the confirming path.** The first action that is not
confirmed is dispatched if it was waiting, deleted, and confirmed; the run
stays orderly and has one unfinished action fewer. -/
theorem Orderly.round (h : Orderly r u run) {i : Nat} {a : Action}
    (hi : run.actions[i]? = some a) (live : a.phase.terminal = false)
    (before : ∀ (j : Nat) (b : Action), j < i → run.actions[j]? = some b →
      b.phase = .confirmed) :
    ∃ t run', Star Step u t ∧ Orderly r t run' ∧ pending run'.actions < pending run.actions := by
  cases phase : a.phase with
  | waiting =>
    have first : ∀ (j : Nat) (b : Action), j < i → run.actions[j]? = some b →
        b.phase ≠ .waiting := by
      intro j b lt hj bw
      rw [before j b lt hj] at bw
      cases bw
    obtain ⟨ok1, h1⟩ := h.dispatch hi phase first
    have hi1 : (run.setPhase i a .sent).actions[i]? = some { a with phase := .sent } :=
      set_get_self run.actions i a _ hi
    obtain ⟨t, star, h2⟩ := h1.settle hi1 rfl
    refine ⟨t, _, Star.head ⟨_, ok1, rfl⟩ star, h2, ?_⟩
    have fewer := pending_set_confirmed_lt (run.actions.set i { a with phase := .sent }) i
      { a with phase := .sent } hi1 rfl
    have same := pending_set_sent run.actions i a hi live
    show pending ((run.actions.set i { a with phase := .sent }).set i
      { a with phase := .confirmed }) < pending run.actions
    rw [← same]
    exact fewer
  | sent =>
    obtain ⟨t, star, h2⟩ := h.settle hi phase
    exact ⟨t, _, star, h2, pending_set_confirmed_lt run.actions i a hi live⟩
  | confirmed =>
    rw [phase] at live
    cases live
  | dead =>
    rw [phase] at live
    cases live

/-- **The finalize of a run with every action confirmed.** It is allowed;
afterwards the lock is free, the run is complete, every action is confirmed
with its object absent, and the run records no leak. -/
theorem Orderly.last (h : Orderly r u run) (zero : pending run.actions = 0) :
    Allowed u (.finalize r) ∧ Confirmed r (apply u (.finalize r)) := by
  have terminal := pending_zero run.actions zero
  have confirmed : ∀ a ∈ run.actions,
      a.phase = .confirmed ∧ u.store a.placement a.digest = none := by
    intro a ha
    obtain ⟨i, hi⟩ := List.getElem?_of_mem ha
    have done := List.all_eq_true.mp terminal a ha
    have isConfirmed : a.phase = .confirmed := by
      rcases (ActionPhase.terminal_iff a.phase).mp done with c | dead
      · exact c
      · exact absurd dead (h.alive i a hi)
    refine ⟨isConfirmed, ?_⟩
    rcases h.target i a hi with gone | ⟨open_, _⟩
    · exact gone
    · exact absurd isConfirmed open_
  have ok : Allowed u (.finalize r) := by
    simp only [Allowed, guard, h.lock, h.found, beq_self_eq_true, Bool.true_and]
    exact terminal
  refine ⟨ok, ?_⟩
  rw [apply_finalize h.found]
  refine ⟨rfl, run.finalized u, Map.set_same _ _ _, rfl, ?_, confirmed⟩
  have none_ : (run.actions.filter fun a =>
      a.phase != .confirmed && u.lifecycleIs a.digest .deleting) = [] :=
    List.filter_eq_nil_iff.mpr fun a ha => by simp [(confirmed a ha).1]
  show ((run.actions.filter fun a =>
      a.phase != .confirmed && u.lifecycleIs a.digest .deleting).map
        fun a => (a.digest, a.placement)) = []
  rw [none_]
  rfl

/-- The confirming path, by the number of unfinished actions. -/
theorem Orderly.confirms_from (r : Nat) :
    ∀ (n : Nat) (u : State) (run : Run), Orderly r u run → pending run.actions = n →
      CanReach Step (Confirmed r) u := by
  intro n
  induction n using Nat.strongRecOn with
  | _ n ih =>
    intro u run h count
    by_cases done : n = 0
    · obtain ⟨ok, ended⟩ := h.last (count.trans done)
      exact CanReach.after ⟨_, ok, rfl⟩ (CanReach.now ended)
    · obtain ⟨i, a, hi, live, before⟩ := first_unconfirmed run.actions (by omega)
        (fun a ha => by
          obtain ⟨i, hi⟩ := List.getElem?_of_mem ha
          exact h.alive i a hi)
      obtain ⟨t, run', star, h', fewer⟩ := h.round hi live before
      exact CanReach.extend star (ih _ (by omega) t run' h' rfl)

/-- **An orderly run can confirm every action.** From any state in which the
run holds the lock, was never given up on, has current targets, and lists
manifests first, some continuation of `dispatch`, provider deletes,
`confirm`, and one `finalize` ends with the run complete, the lock free,
every action confirmed, no action's object left, and no leak recorded. -/
theorem Orderly.confirms (h : Orderly r u run) : CanReach Step (Confirmed r) u :=
  Orderly.confirms_from r _ u run h rfl

/-! ## A collector's run is orderly -/

/-- **A run planned for one unreferenced digest is orderly.** The plan of
`Hub.Oci.sweep_begins` names the stored upload at every placement and the
digest has no manifest naming it, so the conditions of the confirming path
are met when the run is applied. -/
theorem Sweeping.orderly {placed : List Nat} {d : Nat} (h : Sweeping placed r d u run) :
    Orderly r u run := by
  refine ⟨h.lock, h.found, ?_, ?_, ?_, ?_⟩
  · intro i a hi dead
    rcases (h.acts a (List.mem_of_getElem? hi)).2.1 with w | c
    · rw [w] at dead
      cases dead
    · rw [c] at dead
      cases dead
  · intro i a hi
    obtain ⟨isD, _, stored, done⟩ := h.acts a (List.mem_of_getElem? hi)
    rw [isD]
    rcases stored with gone | there
    · exact .inl gone
    · refine .inr ⟨?_, there⟩
      intro confirmed
      rw [done confirmed] at there
      cases there
  · intro i a hi sent
    rcases (h.acts a (List.mem_of_getElem? hi)).2.1 with w | c
    · rw [w] at sent
      cases sent
    · rw [c] at sent
      cases sent
  · intro i a hi _
    have isD := (h.acts a (List.mem_of_getElem? hi)).1
    obtain ⟨row, hb, dead, _⟩ := h.row
    rw [isD]
    refine ⟨⟨row, hb, dead⟩, ?_⟩
    intro m hm parent hp hc
    have impossible := parentsAll_test h.orphan hm hp hc
    cases impossible

/-! ## Why each condition is needed -/

/-- **A dead action stays dead.** No step of the registry moves an action
out of `dead`: `dispatch` needs it waiting, `confirm` needs it sent, and
`giveUp` needs it unfinished. -/
theorem dead_stays_dead {e : Event} (ok : Allowed u e) {i : Nat} {a : Action}
    (hr : u.runs r = some run) (hi : run.actions[i]? = some a) (dead : a.phase = .dead) :
    ∃ run' a', (apply u e).runs r = some run' ∧ run'.actions[i]? = some a' ∧
      a'.phase = .dead := by
  have ha : u.action r i = some (run, a) := State.action_eq.mpr ⟨hr, hi⟩
  by_cases isDispatch : e = .dispatch r i
  · subst isDispatch
    obtain ⟨_, run', a', _, hact, waiting, _⟩ := guard_dispatch ok
    rw [ha] at hact
    cases hact
    rw [dead] at waiting
    cases waiting
  · by_cases isConfirm : e = .confirm r i
    · subst isConfirm
      simp [Allowed, guard, ha, dead] at ok
    · by_cases isGiveUp : e = .giveUp r i
      · subst isGiveUp
        simp [Allowed, guard, ha, dead, ActionPhase.terminal] at ok
      · obtain ⟨run', h1, h2⟩ :=
          Refine.Actions.action_kept ok hr hi isDispatch isConfirm isGiveUp
        exact ⟨run', a, h1, h2, dead⟩

/-- **A dead action is never confirmed.** In every state the registry
reaches afterwards the action is still dead, so its object, if it remains,
is the run's recorded leak. -/
theorem dead_never_confirmed {t : State} (steps : Star Step u t) {i : Nat} {a : Action}
    (hr : u.runs r = some run) (hi : run.actions[i]? = some a) (dead : a.phase = .dead) :
    ∃ run' a', t.runs r = some run' ∧ run'.actions[i]? = some a' ∧ a'.phase = .dead := by
  induction steps with
  | refl => exact ⟨run, a, hr, hi, dead⟩
  | tail _ step ih =>
    obtain ⟨run', a', hr', hi', dead'⟩ := ih
    obtain ⟨e, ok, rfl⟩ := step
    exact dead_stays_dead ok hr' hi' dead'

/-- A conditional delete that names another upload version leaves the store
as it was. -/
theorem stale_delete_misses {p d v stored : Nat} (holds : u.store p d = some stored)
    (stale : stored ≠ v) : (apply u (.providerDelete p d v)).store = u.store := by
  show (if u.store p d = some v then setObject u.store p d none else u.store) = u.store
  rw [holds]
  have miss : ¬ (some stored = some v) := fun eq => stale (Option.some.inj eq)
  simp only [miss, ite_false]

/-- While an action's object is present, its confirmation is refused. -/
theorem present_blocks_confirm {i : Nat} {a : Action} {stored : Nat}
    (ha : u.action r i = some (run, a)) (holds : u.store a.placement a.digest = some stored) :
    ¬ Allowed u (.confirm r i) := by
  intro ok
  simp [Allowed, guard, ha, holds] at ok

/-- **An action whose object was rewritten after the plan cannot be
confirmed.** When the stored upload is not the one the action names, the
provider's delete of the action's request leaves the object, and `confirm`
is refused afterwards. The action can only be given up; the object is then
the run's recorded leak, for `Hub.Oci.Repair`. -/
theorem stale_target_unconfirmable {i : Nat} {a : Action} {stored : Nat}
    (hr : u.runs r = some run) (hi : run.actions[i]? = some a)
    (holds : u.store a.placement a.digest = some stored) (stale : stored ≠ a.version) :
    ¬ Allowed (apply u (.providerDelete a.placement a.digest a.version)) (.confirm r i) := by
  have same := stale_delete_misses (v := a.version) holds stale
  have ha : (apply u (.providerDelete a.placement a.digest a.version)).action r i =
      some (run, a) := State.action_eq.mpr ⟨hr, hi⟩
  exact present_blocks_confirm ha (by rw [same]; exact holds)

end Hub.Oci
