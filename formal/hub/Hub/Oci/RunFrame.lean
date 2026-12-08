import Hub.Oci.Run
import Hub.Oci.Frame

/-!
# From observers to the executable composite

`Hub.Oci.Frame` says, for each mechanism, which registry statements it can
observe and what observing does. `Hub.Oci.Registry.exec` computes a
transaction with *watchers*: functions that compute each mechanism's
observation. This module joins the two, once, for every exit proof: a
watcher is *complete* when it computes every observation its mechanism
allows, every watcher of the composite is complete, and so a list of
statements outside a mechanism's footprint is computed to exactly what the
mechanism's observer says. `turn_some` then assembles a transaction from
the eight parts.

## Theorems

* `all_complete`, `all_outside`, `each_outside`, `each_nil_none`,
  `each_nil_miss`, `each_nil_at`, `sessionWatcher_complete`,
  `ledgerWatcher_complete`, `tagWatcher_complete`, `purgeWatcher_complete`,
  `buildWatcher_complete`, `repairWatcher_complete`, `jobWatcher_complete`,
  `turn_some`.
-/

namespace Hub.Oci.Registry

open Hub.Oci

/-! ## Computed observation -/

namespace Watcher

variable {σ : Type} {m : Machine σ}

/-- A watcher that computes every observation the mechanism allows. -/
def Complete (w : Watcher σ m) : Prop :=
  ∀ a x b, m.follow a x b → w.watch a x = some b

/-- A complete watcher computes every observation of a list. -/
theorem all_complete (w : Watcher σ m) (full : w.Complete) :
    ∀ (xs : List Wire.Event) (a b : σ), m.follows xs a b → w.all xs a = some b
  | [], a, b, h => by
    cases h
    rfl
  | x :: rest, a, b, ⟨k, first, more⟩ => by
    simp only [all, full a x k first]
    exact all_complete w full rest k b more

/-- Statements outside an instance's footprint are observed, and the result
is the observer's. -/
theorem all_outside (w : Watcher σ m) (full : w.Complete) (o : Frame.Observer m)
    {xs : List Wire.Event} {a : σ} {w' : Wire.State} (ran : Wire.run (m.wire a) xs = some w')
    (out : ∀ x ∈ xs, o.outside a x) : w.all xs a = some (o.afters xs a) :=
  all_complete w full xs a _ (o.follows xs a w' ran out).1

/-- Every instance of a list observes statements that are outside the
footprint of each. -/
theorem each_outside (w : Watcher σ m) (full : w.Complete) (o : Frame.Observer m)
    {xs : List Wire.Event} {wire w' : Wire.State} (ran : Wire.run wire xs = some w') :
    ∀ (k : Nat) (as : List σ), (∀ a ∈ as, m.wire a = wire) →
      (∀ a ∈ as, ∀ x ∈ xs, o.outside a x) → w.each none xs k as = some (as.map (o.afters xs))
  | _, [], _, _ => rfl
  | k, a :: rest, shared, out => by
    have here : w.part (pick none k) xs a = some (o.afters xs a) :=
      all_outside w full o (by rw [shared a List.mem_cons_self]; exact ran)
        (out a List.mem_cons_self)
    simp only [each, here, List.map_cons,
      each_outside w full o ran (k + 1) rest (fun b hb => shared b (List.mem_cons_of_mem _ hb))
        (fun b hb => out b (List.mem_cons_of_mem _ hb))]

/-- A transaction that carries nothing and names no instance leaves a list
of instances as it was. -/
theorem each_nil_none (w : Watcher σ m) : ∀ (k : Nat) (as : List σ), w.each none [] k as = some as
  | _, [] => rfl
  | k, a :: rest => by
    have here : w.part (pick none k) [] a = some a := rfl
    simp only [each, here, each_nil_none w (k + 1) rest]

/-- A transaction that carries nothing leaves the instances after the one
it names as they were. -/
theorem each_nil_miss (w : Watcher σ m) (act : Actor σ m) (i : Nat) :
    ∀ (k : Nat) (as : List σ), i < k → w.each (some (i, act)) [] k as = some as
  | _, [], _ => rfl
  | k, a :: rest, lt => by
    have here : w.part (pick (some (i, act)) k) [] a = some a := by
      have miss : pick (some (i, act)) k = none := by
        simp [pick, Nat.ne_of_lt lt]
      rw [miss]
      rfl
    simp only [each, here, each_nil_miss w act i (k + 1) rest (Nat.lt_succ_of_lt lt)]

/-- A transaction that carries nothing changes only the instance it names,
to what that instance's own step gives. -/
theorem each_nil_at (w : Watcher σ m) {act : Actor σ m} {a b : σ}
    (ran : act.run a = some ([], b)) :
    ∀ (as : List σ) (k i : Nat), k ≤ i → as[i - k]? = some a →
      w.each (some (i, act)) [] k as = some (as.set (i - k) b)
  | [], _, _, _, h => by simp at h
  | a0 :: rest, k, i, le, h => by
    by_cases eq : i = k
    · subst eq
      simp only [Nat.sub_self, List.getElem?_cons_zero, Option.some.injEq] at h
      subst h
      have here : w.part (pick (some (i, act)) i) [] a0 = some b := by
        simp [pick, part, ran, all]
      simp only [each, here, each_nil_miss w act i (i + 1) rest (Nat.lt_succ_self i),
        Nat.sub_self, List.set_cons_zero]
    · have lt : k < i := Nat.lt_of_le_of_ne le (Ne.symm eq)
      have split : i - k = (i - (k + 1)) + 1 := by omega
      rw [split, List.getElem?_cons_succ] at h
      have here : w.part (pick (some (i, act)) k) [] a0 = some a0 := by
        have miss : pick (some (i, act)) k = none := by
          simp [pick, eq]
        rw [miss]
        rfl
      simp only [each, here, each_nil_at w ran rest (k + 1) i lt h, split, List.set_cons_succ]

end Watcher

/-- The session watcher computes every observation. -/
theorem sessionWatcher_complete (tm : Oci.Upload.Timing) : (sessionWatcher tm).Complete :=
  fun _ _ _ h => h

/-- The ledger watcher computes every observation. -/
theorem ledgerWatcher_complete : ledgerWatcher.Complete :=
  fun _ _ _ h => h

/-- The tag watcher computes every observation. -/
theorem tagWatcher_complete : tagWatcher.Complete := by
  rintro a x b ⟨ok, rfl⟩
  simp [tagWatcher, ok]

/-- The deletion operation's watcher computes every observation. -/
theorem purgeWatcher_complete : purgeWatcher.Complete := by
  rintro a x b ⟨ok, rfl⟩
  simp [purgeWatcher, ok]

/-- The build watcher computes every observation. -/
theorem buildWatcher_complete : buildWatcher.Complete := by
  rintro a x b ⟨ok, rfl⟩
  simp [buildWatcher, ok]

/-- The repair watcher computes every observation. -/
theorem repairWatcher_complete : repairWatcher.Complete := by
  rintro a x b ⟨ok, rfl⟩
  simp [repairWatcher, ok]

/-- The job watcher computes every observation. -/
theorem jobWatcher_complete (tm : Hub.Job.Timing) : (jobWatcher tm).Complete := by
  rintro a x b ⟨ok, rfl⟩
  simp [jobWatcher, ok]

/-! ## When a transaction commits -/

variable {tm : Timing} {c : State} {w w' : World}

/-- A transaction commits when the registry and every mechanism's part
do. -/
theorem turn_some {xs : List Wire.Event} {cast : Cast tm} {wire : Wire.State}
    {sessions : List Refine.Upload.State} {tags : Refine.Manifest.State}
    {quota : Refine.Quota.State} {purge : Refine.Purge.State}
    {builds : List Refine.Inventory.State} {repairs : List Refine.Repair.State}
    {jobs : List Refine.Actions.State} (hw : Wire.run c.wire xs = some wire)
    (hs : (sessionWatcher tm.upload).each cast.session xs 0 c.sessions = some sessions)
    (ht : tagWatcher.part cast.tag xs c.tags = some tags)
    (hq : ledgerWatcher.part cast.ledger xs c.quota = some quota)
    (hp : purgeWatcher.part cast.purge xs c.purge = some purge)
    (hb : buildWatcher.each cast.build xs 0 c.builds = some builds)
    (hr : repairWatcher.each cast.repair xs 0 c.repairs = some repairs)
    (hj : (jobWatcher tm.job).each cast.job xs 0 c.jobs = some jobs) :
    turn tm c xs cast = some { wire, sessions, tags, quota, purge, builds, repairs, jobs } := by
  simp only [turn, hw, hs, ht, hq, hp, hb, hr, hj]

end Hub.Oci.Registry
