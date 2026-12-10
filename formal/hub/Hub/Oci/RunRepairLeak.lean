import Hub.Oci.RunCollectAll

/-!
# Removing a leaked object, in the composite

A collection run that gives an action up may leave the object behind. When
the run's finalize removes the row anyway (another action of the row was
dispatched, so the row was `deleting`), the bytes stay on that placement
with no catalog row: the run records them as `leaked`, and nothing in the
catalog names them again. The design's answer is an untracked-object
repair (`Hub.Oci.Repair`): an operator plans delete requests for objects
that have no row and no claim, the plan is applied, and the provider acts on
each request.

`Hub.Oci.Registry.repair_can_abort_run` and `repair_can_execute` lifted the
statement-free steps of a plan. This module lifts the rest: the plan, the
apply with its registry statements, and the provider's deletes, as
transactions of the composite, whatever every other mechanism is doing.

## The path

1. `planRepair` with one target per listed placement that holds an object
   of the digest, each naming the upload stored there (`leakTargets`). The
   plan is accepted because the digest has no row and no claim, and a stored
   upload version is one the provider issued (`exec_planRepair`).
2. The plan's `apply`. Its transaction carries one `repair` statement per
   target; each only records a delete request. Nothing committed in
   between, so the plan's epoch is current and its own guard is enough
   (`Hub.Oci.Refine.Repair.apply_allowed`). Every other mechanism observes
   the statements: no session, tag writer, ledger, or job owns a `repair`
   statement, and the deletion operation observes it until the registry is
   deleted (`turn_repair`, `repair_records`).
3. One provider delete per recorded request, each a statement nobody owns
   (`delete_lands`, `deletes_land`). A delete is conditional on the upload
   the request names, which is the one stored, so the object is removed.

The plan is left `applying`; its own exit is
`Hub.Oci.Registry.repair_can_execute`.

## What an implementer must do

A repair plan is built from an inventory of the placement and names the
upload version observed. It is planned only for digests that have no row
and no claim, and applied only while the registry is unlocked and unfenced
at the epoch it was planned at. Those are the plan's own guards; this
module adds none.

## What is assumed

The registry is unlocked, unfenced, and not deleted, and the digest has no
row and no claim. The lock and the fence can always be released first
(`Hub.Oci.Registry.Reached.park`, `Reached.unfence_parked`). A digest whose
row was just removed by a finalize has no claim, because a catalogued digest
has none (`Hub.Oci.StoreInv.claim_fresh`) and a finalize writes no claim.

## Theorems

* `repairs_recorded`: a committed list of `repair` statements adds delete
  requests and changes no other column of the registry.
* `exec_planRepair`: a plan for untracked targets is accepted. The exits
  run the `planRepair` transaction only through this lemma.
* `turn_repair`, `exec_repair_of_turn`: a transaction of one repair plan is
  accepted when its statements commit and are outside every other
  footprint.
* `repair_records`: a repair of untracked objects can be planned and
  applied; only delete requests are added.
* `delete_lands`, `deletes_land`: recorded delete requests can land, one or
  a list; nothing but objects changes.
* `leakTargets_sound`, `leakTargets_cover`: the targets name what is stored,
  and cover every listed placement that stores something.
* `leak_can_repair`: the objects of an untracked digest can be removed from
  any list of placements, with every row, root, run, and claim, the lock,
  the fence, the epoch, and the ledger as they were.
-/

namespace Hub.Oci.Registry

open Hub.Oci
open Hub.Oci.Frame (Observer)

variable {tm : Timing} {w : World}

/-! ## What the statements of an applied plan do -/

/-- The delete request of one action. -/
def request (a : Action) : Intent :=
  ⟨a.placement, a.digest, a.version⟩

/-- **A committed list of `repair` statements adds delete requests and
changes no other column of the registry.** Every request recorded before is
still recorded, and the request of every target is. -/
theorem repairs_recorded :
    ∀ (targets : List Action) (v v' : Wire.State),
      Wire.run v (targets.map Refine.Repair.statement) = some v' →
        ∃ intents, v' = { v with reg := { v.reg with intents } } ∧
          (∀ i ∈ v.reg.intents, i ∈ intents) ∧ ∀ a ∈ targets, request a ∈ intents
  | [], v, v', done => by
    simp only [List.map_nil, Wire.run, Option.some.injEq] at done
    subst done
    exact ⟨v.reg.intents, rfl, fun _ h => h, by intro a h; cases h⟩
  | a :: rest, v, v', done => by
    simp only [List.map_cons, Wire.run] at done
    split at done
    · obtain ⟨intents, eq, old, new⟩ := repairs_recorded rest _ v' done
      refine ⟨intents, eq, fun i h => old i (List.mem_cons_of_mem _ h), ?_⟩
      intro b hb
      rcases List.mem_cons.mp hb with rfl | later
      · exact old _ List.mem_cons_self
      · exact new b later
    · cases done

/-! ## The transactions of a repair -/

/-- **A plan for untracked targets is accepted** while the deletion
operation is neither fenced nor committed. This is the only place the
`planRepair` transaction is run in the exits. -/
theorem exec_planRepair {expires : Nat} {actions : List Oci.Action}
    (ok : untracked w.core.wire.reg actions = true)
    (unfenced : w.core.purge.loc.phase ≠ .fenced)
    (live : w.core.purge.loc.phase ≠ .committed) :
    exec tm w (.planRepair expires actions) = some
      { w with
        core :=
          { w.core with
            repairs := w.core.repairs ++
              [Refine.Repair.State.initial w.core.wire expires actions] } } := by
  have open_ : shut w.core = false := by
    simp [shut, unfenced, live]
  simp only [exec, ok, open_, Bool.not_false, Bool.and_self, ite_true]

/-- **A transaction of one repair plan is accepted when its statements commit
and are outside every other footprint.** The plan takes its own step and
every other mechanism is left as its observer leaves it. Another plan and an
inventory build observe everything. -/
theorem turn_repair {c : State} (good : Good c) {k : Nat} {a : Refine.Repair.State}
    {e : Oci.Repair.Event} {xs : List Wire.Event} {after : Wire.State}
    (found : c.repairs[k]? = some a) (ok : Refine.Repair.Allowed a (.own e))
    (emits : Refine.Repair.emit a e = xs) (ran : Wire.run c.wire xs = some after)
    (sessions : ∀ s ∈ c.sessions, ∀ x ∈ xs, (Frame.Upload.observer tm.upload).outside s x)
    (tags : ∀ x ∈ xs, Frame.Manifest.observer.outside c.tags x)
    (quota : ∀ x ∈ xs, Frame.Quota.observer.outside c.quota x)
    (purge : ∀ x ∈ xs, Frame.Purge.observer.outside c.purge x)
    (jobs : ∀ j ∈ c.jobs, ∀ x ∈ xs, (Frame.Actions.observer tm.job).outside j x) :
    turn tm c xs { repair := some (k, repairActor e) } = some
      { wire := after
        sessions := c.sessions.map ((Frame.Upload.observer tm.upload).afters xs)
        tags := Frame.Manifest.observer.afters xs c.tags
        quota := Frame.Quota.observer.afters xs c.quota
        purge := Frame.Purge.observer.afters xs c.purge
        builds := c.builds.map (Frame.Inventory.observer.afters xs)
        repairs := (c.repairs.map (Frame.Repair.observer.afters xs)).set k
          (Refine.Repair.apply a (.own e))
        jobs := c.jobs.map ((Frame.Actions.observer tm.job).afters xs) } := by
  subst emits
  have own : (repairActor e).run a =
      some (Refine.Repair.emit a e, Refine.Repair.apply a (.own e)) := by
    simp only [repairActor, ok, ite_true]
  have hs := each_watch (sessionWatcher tm.upload) (sessionWatcher_complete _)
    (Frame.Upload.observer tm.upload) ran c.sessions 0 (fun s hs => (good.sessions s hs).1)
    sessions
  have ht := part_watch tagWatcher tagWatcher_complete Frame.Manifest.observer
    (a := c.tags) (by rw [show Refine.Manifest.machine.wire c.tags = c.wire from good.tags.1]
                      exact ran) tags
  have hq := part_watch ledgerWatcher ledgerWatcher_complete Frame.Quota.observer
    (a := c.quota) (by rw [show Refine.Quota.machine.wire c.quota = c.wire from good.quota.1]
                       exact ran) quota
  have hp := part_watch purgeWatcher purgeWatcher_complete Frame.Purge.observer
    (a := c.purge) (by rw [show Refine.Purge.machine.wire c.purge = c.wire from good.purge.1]
                       exact ran) purge
  have hb := each_watch buildWatcher buildWatcher_complete Frame.Inventory.observer ran
    c.builds 0 (fun b hb => (good.builds b hb).1)
    (fun b _ x _ => Frame.Inventory.outside_all b x)
  have hr := each_at repairWatcher repairWatcher_complete Frame.Repair.observer
    (repairActor e) own ran c.repairs 0 k found
    (fun n b hn _ => ⟨(good.repairs b (List.mem_of_getElem? hn)).1,
      fun x _ => Frame.Repair.outside_all b x⟩)
  rw [Nat.zero_add] at hr
  have hj := each_watch (jobWatcher tm.job) (jobWatcher_complete _)
    (Frame.Actions.observer tm.job) ran c.jobs 0 (fun j hj => (good.jobs j hj).1) jobs
  simp only [turn, ran, hs, ht, hq, hp, hb, hr, hj]

/-- An accepted turn of one repair plan is that plan's labelled
transaction. -/
theorem exec_repair_of_turn {k : Nat} {a : Refine.Repair.State} {e : Oci.Repair.Event}
    {c' : State} (found : w.core.repairs[k]? = some a)
    (done : turn tm w.core (Refine.Repair.emit a e) { repair := some (k, repairActor e) } =
      some c') :
    exec tm w (.repair k e) = some { w with core := c' } := by
  simp only [exec, found, done, Option.map_some]

/-- What a repair's bookkeeping leaves alone: the registry but for its
recorded delete requests, the ledger, and the deletion operation's phase. -/
structure Recorded (targets : List Action) (w w' : World) : Prop where
  /-- The composite invariant holds afterwards. -/
  good : Good w'.core
  /-- Only delete requests were added to the registry. -/
  reg : ∃ intents, w'.core.wire.reg = { w.core.wire.reg with intents } ∧
    ∀ a ∈ targets, request a ∈ intents
  /-- The ledger is as it was. -/
  ledger : w'.core.quota.ledger = w.core.quota.ledger
  /-- The deletion operation is in the phase it was in. -/
  phase : w'.core.purge.loc.phase = w.core.purge.loc.phase

/-- **A repair of untracked objects can be planned and applied, in the
composite.** In an unlocked, unfenced registry that is not deleted, two
transactions (the plan, and its apply) record the delete request of every
target, whatever every other mechanism is doing, and change nothing else in
the registry or the ledger. -/
theorem repair_records (good : Good w.core) (free : w.core.wire.reg.lock = none)
    (unfenced : w.core.wire.reg.fence = none) (live : w.core.purge.loc.phase ≠ .committed)
    {targets : List Action} (ok : untracked w.core.wire.reg targets = true) :
    ∃ w', Star (Run tm) w w' ∧ Recorded targets w w' := by
  -- The plan.
  have open_ : w.core.purge.loc.phase ≠ .fenced := by
    intro fenced
    have held := (Refine.Purge.registry_fence good.purge.2).mpr fenced
    rw [good.purge.1, unfenced] at held
    cases held
  have planned := exec_planRepair (tm := tm) (expires := 1) ok open_ live
  generalize hw1 : ({ w with
      core :=
        { w.core with
          repairs := w.core.repairs ++
            [Refine.Repair.State.initial w.core.wire 1 targets] } } : World) = w1 at planned
  have good1 : Good w1.core := exec_good good planned
  have wire1 : w1.core.wire = w.core.wire := by rw [← hw1]
  have found : w1.core.repairs[w.core.repairs.length]? =
      some (Refine.Repair.State.initial w.core.wire 1 targets) := by
    rw [← hw1]
    simp
  have member := List.mem_of_getElem? found
  -- Its apply.
  have unlocked : w.core.wire.reg.unlocked = true := State.unlocked_iff.mpr ⟨free, unfenced⟩
  have allowed : Oci.Repair.Allowed (Refine.Repair.State.initial w.core.wire 1 targets).plan
      (.apply 0) := by
    simp [Oci.Repair.Allowed, Oci.Repair.guard, Refine.Repair.State.initial,
      Oci.Repair.State.initial, unlocked]
  have applies := Refine.Repair.apply_allowed (good1.repairs _ member).2 allowed
  obtain ⟨after, ran⟩ := Option.isSome_iff_exists.mp applies.2.2.2
  have ran1 : Wire.run w1.core.wire (targets.map Refine.Repair.statement) = some after := by
    rw [wire1]
    exact ran
  have each : ∀ {p : Wire.Event → Prop}, (∀ a : Action, p (Refine.Repair.statement a)) →
      ∀ x ∈ targets.map Refine.Repair.statement, p x := by
    intro p h x hx
    obtain ⟨a, _, rfl⟩ := List.mem_map.mp hx
    exact h a
  have live1 : w1.core.purge.loc.phase ≠ .committed := by rw [← hw1]; exact live
  have done := turn_repair (tm := tm) good1 found applies rfl ran1
    (fun s _ => each fun a => Frame.Upload.outside_repair _ s _ _ _)
    (each fun a => Frame.Manifest.outside_repair _ _ _ _)
    (each fun a => Frame.Quota.outside_repair _ _ _ _)
    (each fun a => Frame.Purge.outside_live _ live1 _ (by intro op h; cases h)
      (by intro op h; cases h))
    (fun j _ => each fun a => Frame.Actions.outside_repair _ j _ _ _)
  have applied := exec_repair_of_turn found done
  obtain ⟨intents, eq, _, new⟩ := repairs_recorded targets _ after ran
  refine ⟨_, Star.head ⟨_, planned⟩ (.single ⟨_, applied⟩), exec_good good1 applied,
    ⟨intents, ?_, new⟩, ?_, ?_⟩
  · show after.reg = _
    rw [eq]
    rfl
  · show (Frame.Quota.observer.afters _ w1.core.quota).ledger = _
    rw [Frame.Quota.rows, ← hw1]
  · show (Frame.Purge.observer.afters _ w1.core.purge).loc.phase = _
    rw [Frame.Purge.rows, ← hw1]

/-! ## The provider acts on the requests -/

/-- **A recorded delete request can land, in the composite**: the provider's
delete is a statement nobody owns, even in a deleted registry. The ledger
and the deletion operation's phase are as they were. -/
theorem delete_lands (good : Good w.core) {p d v : Nat}
    (recorded : (⟨p, d, v⟩ : Intent) ∈ w.core.wire.reg.intents) :
    ∃ w', Run tm w w' ∧ Good w'.core ∧
      w'.core.wire.reg = Oci.apply w.core.wire.reg (.providerDelete p d v) ∧
      w'.core.quota.ledger = w.core.quota.ledger ∧
      w'.core.purge.loc.phase = w.core.purge.loc.phase := by
  have guarded : Oci.guard w.core.wire.reg (.providerDelete p d v) = true := by
    simpa [Oci.guard] using recorded
  have un : Unowned w.core (.gc (.providerDelete p d v)) :=
    ⟨by show (_ && _) = true; rw [guarded]; rfl, fun _ _ => rfl, rfl, rfl, fun _ _ => rfl⟩
  have done := registry_runs (tm := tm) good un rfl
  exact ⟨_, ⟨_, done⟩, exec_good good done, rfl, rfl, Frame.Purge.follow_phase _ _⟩

/-- **Every recorded request of a list can land.** Afterwards each target
whose object was absent or was the upload its request names has no object;
no object was created; and nothing but the objects changed in the registry,
with the ledger and the deletion operation's phase as they were. -/
theorem deletes_land :
    ∀ (targets : List Action) (w : World), Good w.core →
      (∀ a ∈ targets, request a ∈ w.core.wire.reg.intents) →
      ∃ w', Star (Run tm) w w' ∧ Good w'.core ∧
        w'.core.wire.reg = { w.core.wire.reg with store := w'.core.wire.reg.store } ∧
        (∀ a ∈ targets,
          (w.core.wire.reg.store a.placement a.digest = none ∨
            w.core.wire.reg.store a.placement a.digest = some a.version) →
          w'.core.wire.reg.store a.placement a.digest = none) ∧
        (∀ p d, w'.core.wire.reg.store p d = none ∨
          w'.core.wire.reg.store p d = w.core.wire.reg.store p d) ∧
        w'.core.quota.ledger = w.core.quota.ledger ∧
        w'.core.purge.loc.phase = w.core.purge.loc.phase
  | [], w, good, _ =>
    ⟨w, .refl w, good, rfl, (by intro a h; cases h), fun _ _ => .inr rfl, rfl, rfl⟩
  | a :: rest, w, good, recorded => by
    obtain ⟨w1, step, good1, reg1, led1, phase1⟩ :=
      delete_lands (tm := tm) good (recorded a List.mem_cons_self)
    have intents1 : w1.core.wire.reg.intents = w.core.wire.reg.intents := by rw [reg1]; rfl
    have store1 : w1.core.wire.reg.store =
        if w.core.wire.reg.store a.placement a.digest = some a.version
        then setObject w.core.wire.reg.store a.placement a.digest none
        else w.core.wire.reg.store := by rw [reg1]; rfl
    have kept1 : ∀ p d, w1.core.wire.reg.store p d = none ∨
        w1.core.wire.reg.store p d = w.core.wire.reg.store p d := by
      intro p d
      rw [store1]
      exact delete_only_removes _ _ _ _ p d
    obtain ⟨w', run, good', reg', gone', kept', led', phase'⟩ :=
      deletes_land rest w1 good1 fun b hb => by
        rw [intents1]
        exact recorded b (List.mem_cons_of_mem _ hb)
    refine ⟨w', Star.head step run, good', ?_, ?_, ?_, led'.trans led1, phase'.trans phase1⟩
    · rw [reg', reg1]
      rfl
    · intro b hb had
      rcases List.mem_cons.mp hb with rfl | later
      · have gone1 : w1.core.wire.reg.store b.placement b.digest = none := by
          rw [store1]
          exact delete_hits had
        rcases kept' b.placement b.digest with none_ | same
        · exact none_
        · rw [same]; exact gone1
      · refine gone' b later ?_
        rcases kept1 b.placement b.digest with none_ | same
        · exact .inl none_
        · rw [same]; exact had
    · intro p d
      rcases kept' p d with none_ | same
      · exact .inl none_
      · rw [same]; exact kept1 p d

/-! ## Removing the objects of an untracked digest -/

/-- One target per listed placement that holds an object of digest `d`, each
naming the upload that is there. -/
def leakTargets (reg : Oci.State) (d : Nat) : List Nat → List Action
  | [] => []
  | p :: rest =>
    match reg.store p d with
    | some v => ⟨d, p, v, .waiting⟩ :: leakTargets reg d rest
    | none => leakTargets reg d rest

/-- Every target is for the digest and names the upload stored at its
placement. -/
theorem leakTargets_sound (reg : Oci.State) (d : Nat) :
    ∀ (ps : List Nat) (a : Action), a ∈ leakTargets reg d ps →
      a.digest = d ∧ reg.store a.placement d = some a.version
  | [], _, h => by cases h
  | p :: rest, a, h => by
    simp only [leakTargets] at h
    split at h
    · next v stored =>
      rcases List.mem_cons.mp h with rfl | later
      · exact ⟨rfl, stored⟩
      · exact leakTargets_sound reg d rest a later
    · exact leakTargets_sound reg d rest a h

/-- Every listed placement holds no object of the digest or has a target. -/
theorem leakTargets_cover (reg : Oci.State) (d : Nat) :
    ∀ (ps : List Nat) (p : Nat), p ∈ ps →
      reg.store p d = none ∨ ∃ a ∈ leakTargets reg d ps, a.placement = p
  | [], _, h => by cases h
  | q :: rest, p, h => by
    simp only [leakTargets]
    rcases List.mem_cons.mp h with rfl | later
    · cases stored : reg.store p d with
      | none => exact .inl rfl
      | some v => exact .inr ⟨_, List.mem_cons_self, rfl⟩
    · rcases leakTargets_cover reg d rest p later with gone | ⟨a, ha, at_⟩
      · exact .inl gone
      · refine .inr ⟨a, ?_, at_⟩
        split
        · exact List.mem_cons_of_mem _ ha
        · exact ha

/-- Where the removal of a leaked object ends, relative to where it began:
no listed placement holds an object of the digest, no object was created,
and nothing else changed in the registry but the delete requests recorded;
the ledger and the deletion operation's phase are as they were. -/
structure Scrubbed (d : Nat) (ps : List Nat) (w w' : World) : Prop where
  /-- The composite invariant holds afterwards. -/
  good : Good w'.core
  /-- No listed placement holds an object of the digest. -/
  gone : ∀ p ∈ ps, w'.core.wire.reg.store p d = none
  /-- No object was created. -/
  kept : ∀ p d', w'.core.wire.reg.store p d' = none ∨
    w'.core.wire.reg.store p d' = w.core.wire.reg.store p d'
  /-- Only objects and delete requests changed in the registry. -/
  reg : w'.core.wire.reg =
    { w.core.wire.reg with
      store := w'.core.wire.reg.store, intents := w'.core.wire.reg.intents }
  /-- The ledger is as it was. -/
  ledger : w'.core.quota.ledger = w.core.quota.ledger
  /-- The deletion operation is in the phase it was in. -/
  phase : w'.core.purge.loc.phase = w.core.purge.loc.phase

/-- **The objects of an untracked digest can be removed from any list of
placements, in the composite.** In an unlocked, unfenced registry that is
not deleted, for a digest with no row and no claim, some continuation plans
a repair naming the upload stored at each listed placement, applies it, and
lets the provider act on each request. Afterwards no listed placement holds
an object of the digest. Every row, root, run, and claim, the lock, the
fence, the epoch, and the ledger are as they were. -/
theorem leak_can_repair (good : Good w.core) (free : w.core.wire.reg.lock = none)
    (unfenced : w.core.wire.reg.fence = none) (live : w.core.purge.loc.phase ≠ .committed)
    {d : Nat} (noRow : w.core.wire.reg.blobs d = none)
    (noClaim : w.core.wire.reg.claims d = none) (ps : List Nat) :
    ∃ w', Star (Run tm) w w' ∧ Scrubbed d ps w w' := by
  have sound := leakTargets_sound w.core.wire.reg d ps
  have ok : untracked w.core.wire.reg (leakTargets w.core.wire.reg d ps) = true := by
    refine List.all_eq_true.mpr fun a ha => ?_
    obtain ⟨isD, stored⟩ := sound a ha
    have issued := good.inv.store.store_issued _ _ _ stored
    simp [isD, noRow, noClaim, issued]
  obtain ⟨w1, run1, good1, ⟨intents, reg1, recorded⟩, led1, phase1⟩ :=
    repair_records (tm := tm) good free unfenced live ok
  have store1 : w1.core.wire.reg.store = w.core.wire.reg.store := by rw [reg1]
  obtain ⟨w2, run2, good2, reg2, gone2, kept2, led2, phase2⟩ :=
    deletes_land (tm := tm) _ w1 good1 fun a ha => by
      rw [reg1]
      exact recorded a ha
  refine ⟨w2, run1.trans run2, good2, ?_, ?_, ?_, led2.trans led1, phase2.trans phase1⟩
  · intro p hp
    rcases leakTargets_cover w.core.wire.reg d ps p hp with gone | ⟨a, ha, rfl⟩
    · rcases kept2 p d with none_ | same
      · exact none_
      · rw [same, store1]; exact gone
    · obtain ⟨isD, stored⟩ := sound a ha
      have := gone2 a ha (.inr (by rw [store1, isD]; exact stored))
      rw [isD] at this
      exact this
  · intro p d'
    rw [← store1]
    exact kept2 p d'
  · rw [reg2, reg1]

end Hub.Oci.Registry
