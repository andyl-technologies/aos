import Hub.Oci.RunFrame

/-!
# Exits of the composite: inventory generations, the fence, deletion

`Hub.Oci.Registry.exec` runs one transaction of the whole registry: every
mechanism takes part, so a transaction is refused when any mechanism cannot
observe one of its statements. An exit proved for one mechanism joined to
the registry (`Hub.Oci.Refine.*`) therefore does not hold of the composite
for free. This module lifts three of them: from **any** composite state
that satisfies the composite invariant (`Good`, which holds in every state
reachable from the empty registry),

* every inventory build can produce a sealed generation at the registry's
  epoch, and under the purge fence an exact one;
* a fenced deletion operation can release the fence;
* an empty, retired, unlocked registry can be deleted, and once it is
  deleted nothing is stored and nothing is in flight, for ever.

## How an exit is lifted

Each step of an exit is one label of `exec`, and for it to commit every
other mechanism must observe its statements. `Hub.Oci.Frame` says when a
mechanism observes a statement (it is outside the mechanism's footprint);
`Watcher.Complete` says the computed observation of `exec` finds every
observation there is. Together (`turn_observed`, `turn_purge`,
`turn_build`) a transaction commits when its statements are outside every
other mechanism's footprint, and the state after it is given explicitly.

The statements these exits carry are few. A build's steps carry none. The
deletion operation carries `fenceTake` and `fenceRelease`, which are outside
every other mechanism's footprint unconditionally. Letting a request in
flight lapse is a registry statement no mechanism owns; the only mechanism
that could refuse to observe it is a committed deletion operation, and a
deleted registry has nothing in flight (`Hub.Oci.Refine.Purge.deleted_leaves_nothing`),
so there is nothing to lapse.

## What the registry asks of `fenceTake`

Only that the collection lock is free
(`Hub.Oci.Refine.Purge.fence_refused_iff`). The composite adds two
conditions to the deletion operation's own `fence` step: every upload
session has ended (`Hub.Oci.Registry.settled`), and no collection run is
planned and every repair plan has ended (`Hub.Oci.Registry.quiesced`). So
`empty_can_delete` takes both as hypotheses; each can always be established
(`Hub.Oci.Registry.Reached.sessions_can_all_close`,
`Hub.Oci.Registry.Reached.can_quiesce`), and
`Hub.Oci.Registry.Reached.empty_registry_can_delete` composes them.

The deletion operation's `inventory p` step is the operation's own listing
of placement `p` (allowed when nothing is in flight and the placement
stores nothing); `exec` does not make it read the build's generation. That
an exact sealed generation is available at that point is `build_can_seal_exact`,
and that an exact sealed empty generation means an empty placement is
`Hub.Oci.Refine.Inventory.exact_empty_means_empty`.

## Theorems

* The bridge from observers to `exec` (`Watcher.Complete` and its lemmas,
  `turn_some`) is in `Hub.Oci.RunFrame`.
* `turn_observed`, `turn_purge`, `turn_build`: when a
  transaction commits and the state after it.
* `others_nil`, `others_lapse`, `others_fenceTake`, `others_fenceRelease`:
  the statements of these exits are outside every other footprint.
* `Good.run`, `run_registry`, `run_purge`, `run_build`: single steps.
* `can_lapse`: every request in flight can lapse.
* `build_at`, `build_can_finish`, `build_can_seal`, `build_can_seal_exact`:
  inventory generations.
* `fence_can_release`: the fence.
* `can_list`, `empty_can_delete`, `exec_purge`, `deleted_stays_empty`:
  deletion.
* `Reached.build_can_seal`, `Reached.build_can_seal_exact`,
  `Reached.fence_can_release`, `Reached.empty_can_delete`,
  `Reached.deleted_stays_empty`: the same from every state reachable from
  the empty registry.
-/

namespace Hub.Oci.Registry

open Hub.Oci

variable {tm : Timing} {c : State} {w w' : World}

/-- The statements are outside the footprint of every mechanism other than
the deletion operation, the builds, and the plans (which observe
everything, or are treated apart). -/
structure Others (c : State) (xs : List Wire.Event) : Prop where
  /-- Outside every session's footprint. -/
  sessions : ∀ a ∈ c.sessions, ∀ x ∈ xs, Refine.Upload.foreign a x = true
  /-- Outside the tag tables' footprint. -/
  tags : ∀ x ∈ xs, Refine.Manifest.foreign x = true
  /-- Outside the ledger's footprint. -/
  quota : ∀ x ∈ xs, Refine.Quota.foreign x = true
  /-- Outside every job's footprint. -/
  jobs : ∀ a ∈ c.jobs, ∀ x ∈ xs, Refine.Actions.foreign a x = true

/-- The composite after every mechanism has observed the statements. -/
def observed (tm : Timing) (c : State) (xs : List Wire.Event) (wire : Wire.State) : State :=
  { wire
    sessions := c.sessions.map ((Frame.Upload.observer tm.upload).afters xs)
    tags := Frame.Manifest.observer.afters xs c.tags
    quota := Frame.Quota.observer.afters xs c.quota
    purge := Frame.Purge.observer.afters xs c.purge
    builds := c.builds.map (Frame.Inventory.observer.afters xs)
    repairs := c.repairs.map (Frame.Repair.observer.afters xs)
    jobs := c.jobs.map ((Frame.Actions.observer tm.job).afters xs) }

/-- **Statements no mechanism owns commit**, and every mechanism observes
them. -/
theorem turn_observed {xs : List Wire.Event} {wire : Wire.State} (good : Good c)
    (ran : Wire.run c.wire xs = some wire) (out : Others c xs)
    (purge : ∀ x ∈ xs, Refine.Purge.foreign c.purge x = true) :
    turn tm c xs {} = some (observed tm c xs wire) :=
  turn_some ran
    (Watcher.each_outside _ (sessionWatcher_complete _) (Frame.Upload.observer _) ran 0 _
      (fun a h => (good.sessions a h).1) out.sessions)
    (Watcher.all_outside _ tagWatcher_complete Frame.Manifest.observer
      (by rw [show Refine.Manifest.machine.wire c.tags = c.wire from good.tags.1]; exact ran)
      out.tags)
    (Watcher.all_outside _ ledgerWatcher_complete Frame.Quota.observer
      (by rw [show Refine.Quota.machine.wire c.quota = c.wire from good.quota.1]; exact ran)
      out.quota)
    (Watcher.all_outside _ purgeWatcher_complete Frame.Purge.observer
      (by rw [show Refine.Purge.machine.wire c.purge = c.wire from good.purge.1]; exact ran)
      purge)
    (Watcher.each_outside _ buildWatcher_complete Frame.Inventory.observer ran 0 _
      (fun a h => (good.builds a h).1) (fun a _ x _ => Frame.Inventory.outside_all a x))
    (Watcher.each_outside _ repairWatcher_complete Frame.Repair.observer ran 0 _
      (fun a h => (good.repairs a h).1) (fun a _ x _ => Frame.Repair.outside_all a x))
    (Watcher.each_outside _ (jobWatcher_complete _) (Frame.Actions.observer _) ran 0 _
      (fun a h => (good.jobs a h).1) out.jobs)

/-- **A step of the deletion operation commits** when the operation allows
it and its statements are outside every other footprint. -/
theorem turn_purge {e : Refine.Purge.Own} {wire : Wire.State} (good : Good c)
    (ok : Refine.Purge.Allowed c.purge (.own e))
    (ran : Wire.run c.wire (Refine.Purge.emit e) = some wire)
    (out : Others c (Refine.Purge.emit e)) :
    turn tm c (Refine.Purge.emit e) { purge := some (purgeActor e) } =
      some
        { observed tm c (Refine.Purge.emit e) wire with
          purge := Refine.Purge.apply c.purge (.own e) } :=
  turn_some ran
    (Watcher.each_outside _ (sessionWatcher_complete _) (Frame.Upload.observer _) ran 0 _
      (fun a h => (good.sessions a h).1) out.sessions)
    (Watcher.all_outside _ tagWatcher_complete Frame.Manifest.observer
      (by rw [show Refine.Manifest.machine.wire c.tags = c.wire from good.tags.1]; exact ran)
      out.tags)
    (Watcher.all_outside _ ledgerWatcher_complete Frame.Quota.observer
      (by rw [show Refine.Quota.machine.wire c.quota = c.wire from good.quota.1]; exact ran)
      out.quota)
    (by simp [Watcher.part, purgeActor, ok, Watcher.all])
    (Watcher.each_outside _ buildWatcher_complete Frame.Inventory.observer ran 0 _
      (fun a h => (good.builds a h).1) (fun a _ x _ => Frame.Inventory.outside_all a x))
    (Watcher.each_outside _ repairWatcher_complete Frame.Repair.observer ran 0 _
      (fun a h => (good.repairs a h).1) (fun a _ x _ => Frame.Repair.outside_all a x))
    (Watcher.each_outside _ (jobWatcher_complete _) (Frame.Actions.observer _) ran 0 _
      (fun a h => (good.jobs a h).1) out.jobs)

/-- **A step of an inventory builder commits** whenever the build allows
it, and changes only that build: it carries no statement. -/
theorem turn_build {k : Nat} {a : Refine.Inventory.State} {e : Refine.Inventory.Own}
    (hk : c.builds[k]? = some a) (ok : Refine.Inventory.Allowed a (.own e)) :
    turn tm c [] { build := some (k, buildActor e) } =
      some { c with builds := c.builds.set k (Refine.Inventory.apply a (.own e)) } := by
  have ran : (buildActor e).run a = some ([], Refine.Inventory.apply a (.own e)) := by
    simp [buildActor, ok]
  have builds := Watcher.each_nil_at buildWatcher ran c.builds 0 k (Nat.zero_le k) hk
  exact turn_some rfl (Watcher.each_nil_none _ 0 _) rfl rfl rfl builds
    (Watcher.each_nil_none _ 0 _) (Watcher.each_nil_none _ 0 _)

/-! ## Statements outside every footprint -/

/-- No statement is outside nothing. -/
theorem others_nil (c : State) : Others c [] :=
  ⟨fun _ _ _ h => (by cases h), fun _ h => (by cases h), fun _ h => (by cases h),
    fun _ _ _ h => (by cases h)⟩

/-- Letting a request lapse is outside every footprint. -/
theorem others_lapse (c : State) : Others c [.lapse] :=
  ⟨fun _ _ x h => (by cases List.mem_singleton.mp h; rfl),
    fun x h => (by cases List.mem_singleton.mp h; rfl),
    fun x h => (by cases List.mem_singleton.mp h; rfl),
    fun _ _ x h => (by cases List.mem_singleton.mp h; rfl)⟩

/-- Taking the fence is outside every other footprint. -/
theorem others_fenceTake (c : State) (op : Nat) : Others c [.gc (.fenceTake op)] :=
  ⟨fun _ _ x h => (by cases List.mem_singleton.mp h; rfl),
    fun x h => (by cases List.mem_singleton.mp h; rfl),
    fun x h => (by cases List.mem_singleton.mp h; rfl),
    fun _ _ x h => (by cases List.mem_singleton.mp h; rfl)⟩

/-- Releasing the fence is outside every other footprint. -/
theorem others_fenceRelease (c : State) (op : Nat) : Others c [.gc (.fenceRelease op)] :=
  ⟨fun _ _ x h => (by cases List.mem_singleton.mp h; rfl),
    fun x h => (by cases List.mem_singleton.mp h; rfl),
    fun x h => (by cases List.mem_singleton.mp h; rfl),
    fun _ _ x h => (by cases List.mem_singleton.mp h; rfl)⟩

/-! ## Single steps -/

/-- The composite invariant holds along every run. -/
theorem Good.run (run : Star (Run tm) w w') (good : Good w.core) : Good w'.core :=
  Star.invariant (inv := fun u => Good u.core)
    (fun _ _ g st => let ⟨_, done⟩ := st; exec_good g done) run good

/-- A registry statement that is outside every footprint is a step. -/
theorem run_registry {x : Wire.Event} (good : Good w.core) (ok : Wire.Allowed w.core.wire x)
    (out : Others w.core [x]) (purge : Refine.Purge.foreign w.core.purge x = true) :
    Run tm w
      { w with
        core := observed tm w.core [x] (Wire.apply w.core.wire x)
        plans := planned x ++ w.plans } := by
  have guarded : Wire.guard w.core.wire x = true := ok
  have ran : Wire.run w.core.wire [x] = some (Wire.apply w.core.wire x) := by
    simp only [Wire.run, guarded, ite_true]
  refine ⟨.registry x, ?_⟩
  simp only [exec, turn_observed good ran out
    (fun y h => by cases List.mem_singleton.mp h; exact purge), Option.map_some]

/-- A step of the deletion operation whose statements are outside every
other footprint is a step of the composite. -/
theorem run_purge {e : Refine.Purge.Own} (good : Good w.core)
    (ok : Refine.Purge.Allowed w.core.purge (.own e)) (quiet : settled w.core e = true)
    (calm : quiesced w e = true) (out : Others w.core (Refine.Purge.emit e)) :
    ∃ wire, Wire.run w.core.wire (Refine.Purge.emit e) = some wire ∧
      Run tm w
        { w with
          core :=
            { observed tm w.core (Refine.Purge.emit e) wire with
              purge := Refine.Purge.apply w.core.purge (.own e) } } := by
  obtain ⟨wire, ran⟩ := Option.isSome_iff_exists.mp ok.2
  rw [good.purge.1] at ran
  refine ⟨wire, ran, .purge e, ?_⟩
  simp only [exec, quiet, calm, Bool.and_self, ite_true, turn_purge good ok ran out,
    Option.map_some]

/-- A step of an inventory builder is a step of the composite. -/
theorem run_build {k : Nat} {a : Refine.Inventory.State} {e : Refine.Inventory.Own}
    (hk : w.core.builds[k]? = some a) (ok : Refine.Inventory.Allowed a (.own e)) :
    Run tm w
      { w with
        core :=
          { w.core with
            builds := w.core.builds.set k (Refine.Inventory.apply a (.own e)) } } := by
  refine ⟨.build k e, ?_⟩
  simp only [exec, (List.getElem?_eq_some_iff.mp hk).1, ite_true, turn_build hk ok,
    Option.map_some]

/-! ## Requests in flight -/

/-- **Every request in flight can lapse**, in the composite: the registry,
the placements of the builds, and the deletion operation's phase and
configuration are as they were. -/
theorem can_lapse :
    ∀ (n : Nat) (w : World), Good w.core → w.core.wire.flight.length = n →
      ∃ w', Star (Run tm) w w' ∧ w'.core.wire.flight = [] ∧
        w'.core.wire.reg = w.core.wire.reg ∧
        w'.core.builds.map (·.placement) = w.core.builds.map (·.placement) ∧
        w'.core.purge.loc.phase = w.core.purge.loc.phase ∧
        w'.core.purge.loc.retired = w.core.purge.loc.retired ∧
        w'.core.purge.loc.placements = w.core.purge.loc.placements
  | 0, w, _, len => ⟨w, .refl w, List.length_eq_zero_iff.mp len, rfl, rfl, rfl, rfl, rfl⟩
  | n + 1, w, good, len => by
    have flying : w.core.wire.flight ≠ [] := by
      intro none
      rw [none] at len
      cases len
    have ok : Wire.Allowed w.core.wire .lapse := by
      show Wire.guard w.core.wire .lapse = true
      simp [Wire.guard, flying]
    -- A deleted registry has nothing in flight, so the operation is not committed.
    have live : w.core.purge.loc.phase ≠ .committed := by
      intro deleted
      have settled := (Refine.Purge.deleted_leaves_nothing good.purge.2 deleted).1
      rw [good.purge.1] at settled
      exact flying settled
    have step : Run tm w _ := run_registry good ok (others_lapse w.core)
      (Frame.Purge.outside_live w.core.purge live .lapse (by intro op h; cases h)
        (by intro op h; cases h))
    have shorter : (Wire.apply w.core.wire .lapse).flight.length = n := by
      show w.core.wire.flight.tail.length = n
      rw [List.length_tail, len]
      rfl
    obtain ⟨w', run, settled, reg, builds, phase, retired, places⟩ :=
      can_lapse n _ (Good.run (.single step) good) shorter
    refine ⟨w', Star.head step run, settled, reg, ?_, ?_, ?_, ?_⟩
    · rw [builds]
      show (w.core.builds.map (Frame.Inventory.observer.afters [.lapse])).map (·.placement) = _
      rw [List.map_map]
      exact List.map_congr_left fun a _ => (Frame.Inventory.rows [.lapse] a).1
    · rw [phase]
      exact Frame.Purge.rows [.lapse] w.core.purge
    · rw [retired]
      rfl
    · rw [places]
      rfl

/-! ## Inventory generations -/

/-- A build found at a position is still at that position, for the same
placement, when the builds' placements did not change. -/
theorem build_at {before after : List Refine.Inventory.State} {k : Nat}
    {a : Refine.Inventory.State} (same : after.map (·.placement) = before.map (·.placement))
    (hk : before[k]? = some a) : ∃ b, after[k]? = some b ∧ b.placement = a.placement := by
  have at_ := congrArg (·[k]?) same
  simp only [List.getElem?_map, hk, Option.map_some] at at_
  obtain ⟨b, hb, place⟩ := Option.map_eq_some_iff.mp at_
  exact ⟨b, hb, place⟩

/-- The holder of a build's lease appends the rest of the listing and
seals, in the composite, with the registry and every other mechanism
untouched. -/
theorem build_can_finish (r k : Nat) :
    ∀ (left : Nat) (w : World) (a : Refine.Inventory.State), w.core.builds[k]? = some a →
      Oci.Inventory.holds a.loc r = true → a.loc.generation.epoch = a.loc.epoch →
      a.loc.generation.sealed = false → a.loc.cursor r + left = a.loc.objects.length →
      ∃ w' b, Star (Run tm) w w' ∧ w'.core.builds[k]? = some b ∧
        b.loc.generation.sealed = true ∧ b.loc.generation.epoch = b.loc.epoch ∧
        w'.core.wire = w.core.wire ∧ b.placement = a.placement := by
  intro left
  induction left with
  | zero =>
    intro w a hk held current open_ done
    have ok : Refine.Inventory.Allowed a (.own (.complete r)) :=
      (Refine.Inventory.complete_allowed_iff r).mpr
        (by simp [Oci.Inventory.Allowed, Oci.Inventory.guard, held, current, open_]; omega)
    exact ⟨_, _, .single (run_build hk ok),
      List.getElem?_set_self (List.getElem?_eq_some_iff.mp hk).1, rfl, current, rfl, rfl⟩
  | succ n ih =>
    intro w a hk held current open_ more
    have bound : a.loc.cursor r < a.loc.objects.length := by omega
    obtain ⟨d0, next⟩ : ∃ d0, a.loc.objects[a.loc.cursor r]? = some d0 :=
      ⟨_, List.getElem?_eq_getElem bound⟩
    have ok : Refine.Inventory.Allowed a (.own (.append r)) :=
      (Refine.Inventory.append_allowed_iff r).mpr
        (by simp [Oci.Inventory.Allowed, Oci.Inventory.guard, held, current, open_, bound])
    have eq : Refine.Inventory.apply a (.own (.append r)) =
        { a with
          loc :=
            { a.loc with
              cursor := fun x => if x = r then a.loc.cursor r + 1 else a.loc.cursor x
              generation :=
                { a.loc.generation with pages := a.loc.generation.pages ++ [d0] } } } := by
      simp only [Refine.Inventory.apply, Refine.Inventory.Own.event, Oci.Inventory.apply, next]
    obtain ⟨w', b, run, hb, sealed, current', wire, place⟩ :=
      ih
        { w with
          core :=
            { w.core with
              builds := w.core.builds.set k (Refine.Inventory.apply a (.own (.append r))) } }
        (Refine.Inventory.apply a (.own (.append r)))
        (List.getElem?_set_self (List.getElem?_eq_some_iff.mp hk).1)
        (by rw [eq]; exact held) (by rw [eq]; exact current) (by rw [eq]; exact open_)
        (by rw [eq]; simp; omega)
    exact ⟨w', b, Star.head (run_build hk ok) run, hb, sealed, current', wire,
      place.trans (by rw [eq])⟩

/-- **Every inventory build can produce a sealed generation at the
registry's epoch**, in the composite, whatever every other mechanism is
doing: the requests in flight lapse, a replica takes the lease, lists the
placement, and seals. The registry is as it was. -/
theorem build_can_seal (good : Good w.core) {k : Nat} {a : Refine.Inventory.State}
    (hk : w.core.builds[k]? = some a) (r : Nat) :
    CanReach (Run tm)
      (fun w' => ∃ b, w'.core.builds[k]? = some b ∧ b.placement = a.placement ∧
        b.wire = w'.core.wire ∧ Refine.Inventory.Agree b ∧ b.loc.generation.sealed = true ∧
        b.loc.generation.epoch = w'.core.wire.reg.epoch ∧
        w'.core.wire.reg = w.core.wire.reg) w := by
  obtain ⟨w1, run1, settled, reg1, builds1, _⟩ := can_lapse (tm := tm) _ w good rfl
  have good1 := Good.run run1 good
  obtain ⟨a1, hk1, place1⟩ := build_at builds1 hk
  obtain ⟨wire1, _⟩ := good1.builds a1 (List.mem_of_getElem? hk1)
  have ok : Refine.Inventory.Allowed a1 (.own (.begin_ r)) :=
    (Refine.Inventory.begin_allowed_iff r).mpr fun _ => by rw [wire1]; exact settled
  have step := run_build (tm := tm) hk1 ok
  obtain ⟨w3, b, run3, hb, sealed, current, wire3, place3⟩ :=
    build_can_finish (tm := tm) r k a1.loc.objects.length
      { w1 with
        core :=
          { w1.core with
            builds := w1.core.builds.set k (Refine.Inventory.apply a1 (.own (.begin_ r))) } }
      (Refine.Inventory.apply a1 (.own (.begin_ r)))
      (List.getElem?_set_self (List.getElem?_eq_some_iff.mp hk1).1)
      (by simp [Refine.Inventory.apply, Refine.Inventory.Own.event, Oci.Inventory.apply,
        Oci.Inventory.holds]) rfl rfl
      (by simp [Refine.Inventory.apply, Refine.Inventory.Own.event, Oci.Inventory.apply])
  have run : Star (Run tm) w w3 := run1.trans (Star.head step run3)
  obtain ⟨wireB, agreeB⟩ := (Good.run run good).builds b (List.mem_of_getElem? hb)
  refine ⟨w3, run, b, hb, place3.trans place1, wireB, agreeB, sealed, ?_, ?_⟩
  · rw [current, agreeB.epoch, wireB]
  · rw [wire3]
    exact reg1

/-- **Under the purge fence every build can produce an exact sealed
generation**, in the composite, so registry deletion is never left waiting
for a listing it could trust. -/
theorem build_can_seal_exact (good : Good w.core) {k : Nat} {a : Refine.Inventory.State}
    (hk : w.core.builds[k]? = some a) (fenced : w.core.wire.reg.fence.isSome = true) (r : Nat) :
    CanReach (Run tm)
      (fun w' => ∃ b, w'.core.builds[k]? = some b ∧ b.placement = a.placement ∧
        Refine.Inventory.Agree b ∧ Refine.Inventory.Exact b ∧
        b.loc.generation.sealed = true ∧ w'.core.wire.reg = w.core.wire.reg) w := by
  obtain ⟨w', run, b, hb, place, wire, agree, sealed, current, reg⟩ :=
    build_can_seal (tm := tm) good hk r
  exact ⟨w', run, b, hb, place, agree,
    ⟨by rw [wire]; exact current, by rw [wire, reg]; exact fenced⟩, sealed, reg⟩

/-! ## The fence -/

/-- **A fenced deletion operation can always release the fence**, in the
composite: it fails, with no other condition, and every other mechanism
observes the release. -/
theorem fence_can_release (good : Good w.core) (fenced : w.core.purge.loc.phase = .fenced) :
    CanReach (Run tm)
      (fun w' => w'.core.wire.reg.fence = none ∧ w'.core.purge.loc.phase = .failed) w := by
  have ok := Refine.Purge.fail_allowed good.purge.2
    (by simp [Oci.Purge.Allowed, Oci.Purge.guard, fenced])
  obtain ⟨wire, _, step⟩ := run_purge (tm := tm) good ok rfl rfl
    (others_fenceRelease w.core Refine.Purge.op)
  refine CanReach.after step (CanReach.now ⟨?_, rfl⟩)
  have shared := (Good.run (.single step) good).purge.1
  have after := (Refine.Purge.own_wire_one (x := .gc (.fenceRelease Refine.Purge.op)) rfl ok).2
  rw [← shared]
  show (Refine.Purge.apply w.core.purge (.own .fail)).wire.reg.fence = none
  rw [after]
  rfl

/-! ## Deleting an empty registry -/

/-- Under the fence, with nothing in flight, the deletion operation can
list every placement of a list that stores nothing, in the composite, with
the registry untouched. -/
theorem can_list :
    ∀ (todo : List Nat) (w : World), Good w.core → w.core.purge.loc.phase = .fenced →
      w.core.wire.flight = [] → (∀ p ∈ todo, ∀ d, w.core.wire.reg.store p d = none) →
      ∃ w', Star (Run tm) w w' ∧ w'.core.purge.loc.phase = .fenced ∧
        w'.core.wire = w.core.wire ∧
        w'.core.purge.loc.retired = w.core.purge.loc.retired ∧
        w'.core.purge.loc.placements = w.core.purge.loc.placements ∧
        (∀ p ∈ todo, p ∈ w'.core.purge.loc.listedEmpty) ∧
        ∀ p ∈ w.core.purge.loc.listedEmpty, p ∈ w'.core.purge.loc.listedEmpty
  | [], w, _, fenced, _, _ =>
    ⟨w, .refl w, fenced, rfl, rfl, rfl, (by intro p h; cases h), fun _ h => h⟩
  | p :: rest, w, good, fenced, settled, empty => by
    have ok := Refine.Purge.inventory_allowed_of_empty (p := p) good.purge.2 fenced
      (by rw [good.purge.1]; exact settled)
      (fun d => by rw [good.purge.1]; exact empty p List.mem_cons_self d)
    obtain ⟨wire, ran, step⟩ := run_purge (tm := tm) good ok rfl rfl (others_nil w.core)
    have same : wire = w.core.wire := (Option.some.inj ran).symm
    subst same
    obtain ⟨w', run, f, wire', retired, places, listed, kept⟩ :=
      can_list rest _ (Good.run (.single step) good) fenced settled
        (fun q hq d => empty q (List.mem_cons_of_mem _ hq) d)
    refine ⟨w', Star.head step run, f, wire', retired, places, ?_,
      fun q hq => kept q (List.mem_cons_of_mem _ hq)⟩
    intro q hq
    rcases List.mem_cons.mp hq with rfl | later
    · exact kept q List.mem_cons_self
    · exact listed q later

/-- **An empty, retired registry can be deleted**, in the composite. From a
pending operation on a registry whose retire run completed, whose
collection lock is free, whose upload sessions have all ended (each can:
`Hub.Oci.Registry.Reached.session_can_end`), in which no collection run is
still planned and every repair plan has ended (`quiesced`; each can be
brought there: `Hub.Oci.Registry.Reached.can_quiesce`), and whose placements
store nothing, some continuation commits the deletion: take the fence, let
every request in flight lapse, list every placement, commit. -/
theorem empty_can_delete (good : Good w.core) (pending : w.core.purge.loc.phase = .pending)
    (retired : w.core.purge.loc.retired = true) (free : w.core.wire.reg.lock = none)
    (ended : w.core.sessions.all closed = true) (calm : quiesced w .fence = true)
    (empty : ∀ p ∈ w.core.purge.loc.placements, ∀ d, w.core.wire.reg.store p d = none) :
    CanReach (Run tm) (fun w' => w'.core.purge.loc.phase = .committed) w := by
  -- Take the fence.
  have ok1 : Refine.Purge.Allowed w.core.purge (.own .fence) :=
    (Refine.Purge.fence_refused_iff good.purge.2
      (by simp [Oci.Purge.Allowed, Oci.Purge.guard, pending])).mpr
      (by rw [good.purge.1]; exact free)
  obtain ⟨wire1, ran1, step1⟩ := run_purge (tm := tm) good ok1 ended calm
    (others_fenceTake w.core Refine.Purge.op)
  have good1 := Good.run (.single step1) good
  have store1 : wire1.reg.store = w.core.wire.reg.store := by
    rw [run_one ran1]
    rfl
  -- Let every request in flight lapse.
  obtain ⟨w2, run2, settled2, reg2, _, fenced2, retired2, places2⟩ :=
    can_lapse (tm := tm) _ _ good1 rfl
  have good2 := Good.run run2 good1
  -- List every placement.
  obtain ⟨w3, run3, fenced3, wire3, retired3, places3, listed3, _⟩ :=
    can_list (tm := tm) w.core.purge.loc.placements w2 good2 (fenced2.trans rfl) settled2
      (fun p hp d => by
        rw [reg2]
        exact (congrFun (congrFun store1 p) d).trans (empty p hp d))
  have good3 := Good.run run3 good2
  -- Commit.
  have every : ∀ p ∈ w3.core.purge.loc.placements, p ∈ w3.core.purge.loc.listedEmpty := by
    rw [places3, places2]
    exact listed3
  have done : w3.core.purge.loc.retired = true := (retired3.trans retired2).trans retired
  have settled : w3.core.purge.loc.inflight = [] := by
    rw [good3.purge.2.flight, good3.purge.1, wire3]
    exact settled2
  have ok4 : Refine.Purge.Allowed w3.core.purge (.own .commit) :=
    Refine.Purge.commit_allowed good3.purge.2 (by
      simp only [Oci.Purge.Allowed, Oci.Purge.guard, fenced3, done, settled, beq_self_eq_true,
        List.isEmpty_nil, Bool.and_self, Bool.true_and, List.all_eq_true, List.contains_iff_mem]
      exact every)
  obtain ⟨wire4, _, step4⟩ := run_purge (tm := tm) good3 ok4 rfl rfl
    (others_fenceRelease w3.core Refine.Purge.op)
  exact ⟨_, ((Star.single step1).trans (run2.trans run3)).tail step4, rfl⟩

/-- Every transaction of the composite is a run of the deletion operation
joined to the registry. -/
theorem exec_purge {l : Label} (done : exec tm w l = some w') :
    Star Refine.Purge.Step w.core.purge w'.core.purge := by
  have ofTurn : ∀ {xs : List Wire.Event} {cast : Cast tm} {c' : State},
      turn tm w.core xs cast = some c' → Star Refine.Purge.Step w.core.purge c'.purge := by
    intro xs cast c' ran
    obtain ⟨_, _, _, _, _, purge, _⟩ := turn_step ran
    exact Machine.Acts.star _ purge
  have viaTurn : ∀ {xs : List Wire.Event} {cast : Cast tm},
      (turn tm w.core xs cast).map (fun c => ({ w with core := c } : World)) = some w' →
      Star Refine.Purge.Step w.core.purge w'.core.purge := by
    intro xs cast h
    obtain ⟨c, ran, rfl⟩ := Option.map_eq_some_iff.mp h
    exact ofTurn ran
  cases l with
  | open_ id digest placement children expires =>
    simp only [exec] at done
    split at done
    case isFalse => cases done
    obtain ⟨c, ran, rfl⟩ := Option.map_eq_some_iff.mp done
    exact (ofTurn ran : Star Refine.Purge.Step w.core.purge c.purge)
  | session k e now =>
    simp only [exec] at done
    split at done
    · exact viaTurn done
    · cases done
  | send k =>
    simp only [exec] at done
    split at done
    · exact viaTurn done
    · cases done
  | tag e now => exact viaTurn done
  | purge e =>
    simp only [exec] at done
    split at done
    · exact viaTurn done
    · cases done
  | build k e =>
    simp only [exec] at done
    split at done
    · exact viaTurn done
    · cases done
  | planRepair expires actions =>
    simp only [exec] at done
    split at done
    · cases done; exact .refl _
    · cases done
  | repair k e =>
    simp only [exec] at done
    split at done
    · exact viaTurn done
    · cases done
  | enqueue r i payload =>
    simp only [exec] at done
    split at done
    · cases done; exact .refl _
    · cases done
  | job k wk =>
    simp only [exec] at done
    split at done
    · exact viaTurn done
    · cases done
  | finalize r => exact viaTurn done
  | registry x =>
    obtain ⟨c, ran, rfl⟩ := Option.map_eq_some_iff.mp done
    exact ofTurn ran

/-- **A deleted registry stays deleted and empty**, in the composite: after
the deletion commits, whatever any mechanism does, the operation stays
committed, nothing is in flight, and no placement of the registry holds an
object. -/
theorem deleted_stays_empty (good : Good w.core) (deleted : w.core.purge.loc.phase = .committed)
    (run : Star (Run tm) w w') :
    w'.core.purge.loc.phase = .committed ∧ w'.core.wire.flight = [] ∧
      ∀ p ∈ w.core.purge.loc.placements, ∀ d, w'.core.wire.reg.store p d = none := by
  have local_ : Star Refine.Purge.Step w.core.purge w'.core.purge := by
    induction run with
    | refl => exact .refl _
    | tail _ step ih =>
      obtain ⟨l, done⟩ := step
      exact ih.trans (exec_purge done)
  have stays := Refine.Purge.deleted_stays_empty good.purge.2 deleted local_
  rw [(Good.run run good).purge.1] at stays
  exact stays

/-! ## From every reachable state -/

variable {placements : List Nat} {limit : Nat}

/-- From every state reachable from the empty registry, every inventory
build can produce a sealed generation at the registry's epoch. -/
theorem Reached.build_can_seal (reached : Reached tm placements limit w) {k : Nat}
    {a : Refine.Inventory.State} (hk : w.core.builds[k]? = some a) (r : Nat) :
    CanReach (Run tm)
      (fun w' => ∃ b, w'.core.builds[k]? = some b ∧ b.placement = a.placement ∧
        b.wire = w'.core.wire ∧ Refine.Inventory.Agree b ∧ b.loc.generation.sealed = true ∧
        b.loc.generation.epoch = w'.core.wire.reg.epoch ∧
        w'.core.wire.reg = w.core.wire.reg) w :=
  Registry.build_can_seal reached.good hk r

/-- From every state reachable from the empty registry in which the fence
is held, every inventory build can produce an exact sealed generation. -/
theorem Reached.build_can_seal_exact (reached : Reached tm placements limit w) {k : Nat}
    {a : Refine.Inventory.State} (hk : w.core.builds[k]? = some a)
    (fenced : w.core.wire.reg.fence.isSome = true) (r : Nat) :
    CanReach (Run tm)
      (fun w' => ∃ b, w'.core.builds[k]? = some b ∧ b.placement = a.placement ∧
        Refine.Inventory.Agree b ∧ Refine.Inventory.Exact b ∧
        b.loc.generation.sealed = true ∧ w'.core.wire.reg = w.core.wire.reg) w :=
  Registry.build_can_seal_exact reached.good hk fenced r

/-- From every state reachable from the empty registry, a fenced deletion
operation can release the fence. -/
theorem Reached.fence_can_release (reached : Reached tm placements limit w)
    (fenced : w.core.purge.loc.phase = .fenced) :
    CanReach (Run tm)
      (fun w' => w'.core.wire.reg.fence = none ∧ w'.core.purge.loc.phase = .failed) w :=
  Registry.fence_can_release reached.good fenced

/-- From every state reachable from the empty registry, an empty, retired,
unlocked registry with a pending deletion can be deleted. -/
theorem Reached.empty_can_delete (reached : Reached tm placements limit w)
    (pending : w.core.purge.loc.phase = .pending) (retired : w.core.purge.loc.retired = true)
    (free : w.core.wire.reg.lock = none) (ended : w.core.sessions.all closed = true)
    (calm : quiesced w .fence = true)
    (empty : ∀ p ∈ w.core.purge.loc.placements, ∀ d, w.core.wire.reg.store p d = none) :
    CanReach (Run tm) (fun w' => w'.core.purge.loc.phase = .committed) w :=
  Registry.empty_can_delete reached.good pending retired free ended calm empty

/-- From every state reachable from the empty registry, a deleted registry
stays deleted and empty. -/
theorem Reached.deleted_stays_empty (reached : Reached tm placements limit w)
    (deleted : w.core.purge.loc.phase = .committed) (run : Star (Run tm) w w') :
    w'.core.purge.loc.phase = .committed ∧ w'.core.wire.flight = [] ∧
      ∀ p ∈ w.core.purge.loc.placements, ∀ d, w'.core.wire.reg.store p d = none :=
  Registry.deleted_stays_empty reached.good deleted run

end Hub.Oci.Registry
