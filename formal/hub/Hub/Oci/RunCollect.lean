import Hub.Oci.CollectTrail
import Hub.Oci.RunLedger
import Hub.Oci.RunFrame

/-!
# Collecting a garbage blob in the composite, with its quota returned

`Hub.Oci.Collect` shows that a garbage row can be collected from every
placement in the registry protocol alone. This module replays that
collection in the composite of `Hub.Oci.Registry.exec`, where every
mechanism must take part in every transaction, and adds what the registry
protocol cannot say: **the organization gets the blob's bytes back.**

## The continuation

From a composite state whose registry is unlocked and unfenced, for a
catalogued row with no root and no manifest naming it, the continuation is:

1. `registry (plan ..)` and `registry (apply ..)`: a run for the one digest
   with one delete action per placement of the row, applied at a reading
   past the row's grace (the continuation chooses the reading, so no
   hypothesis about time is needed);
2. for each action, `registry (dispatch ..)`, `registry (providerDelete ..)`,
   `registry (confirm ..)`. No job row is enqueued for the run, so no job
   owns these statements;
3. `finalize r`: the registry's finalize and the ledger's uncharge in one
   transaction.

Every statement of 1 and 2 is outside the footprint of every mechanism
(`Lane.unowned`): no session, tag writer, or ledger step is involved, the
run is new so no existing job names it, and the deletion operation observes
anything while it has not committed. So each is a composite transaction in
which everybody observes (`registry_runs`), and none of them touches the
ledger. The finalize is the ledger's own transaction (`finalize_runs`), and
`sweep_returns` reads off what it does to the reservation of the digest.

## What is assumed

`collectable_returned` holds in every reachable composite state, with these
hypotheses stated and not discharged:

* the registry is unlocked and unfenced now. Reaching such a state from an
  arbitrary reachable one while the row stays garbage (finishing whatever
  run holds the lock, releasing a fence) is not proved here;
* the deletion operation has not committed. A committed operation observes
  only provider deletes, so nothing else can be lifted past it;
* a run identity that was never used is given.

## Theorems

* `each_one`, `turn_one`: a transaction of one statement in which every
  mechanism but the ledger observes.
* `registry_runs`, `finalize_runs`: the `registry` label and the `finalize`
  label are accepted, with the state after them given explicitly.
* `Lane.unowned`, `Lane.step`, `Lane.finalize`: the statements of a
  collection by a new run lift to composite transactions, and the lane is
  kept.
* `freed_ge`, `sweep_returns`: the uncharge releases the reservation of a
  removed row and lowers use by at least its bytes.
* `sweep_ends`: a sweep in the composite can be carried to the end.
* `collectable_returned`: **a garbage blob can be collected from every
  placement and its quota returned**, as one `CanReach` of the composite.
-/

namespace Hub.Oci.Registry

open Hub.Oci
open Hub.Oci.Quota (Reservation)

variable {tm : Timing} {w : World} {c : State} {x : Wire.Event}

/-! ## One statement that everybody observes -/

/-- A list of instances that each observe one statement, with nobody
acting. -/
theorem each_one {σ : Type} {m : Machine σ} (wt : Watcher σ m) (x : Wire.Event) (f : σ → σ) :
    ∀ (k : Nat) (as : List σ), (∀ a ∈ as, wt.watch a x = some (f a)) →
      wt.each none [x] k as = some (as.map f)
  | _, [], _ => rfl
  | k, a :: rest, h => by
    have first : wt.part (Watcher.pick (none : Option (Nat × Actor σ m)) k) [x] a =
        some (f a) := by
      simp only [Watcher.pick, Watcher.part, Watcher.all, h a List.mem_cons_self]
    have others := each_one wt x f (k + 1) rest (fun b hb => h b (List.mem_cons_of_mem _ hb))
    simp only [Watcher.each, first, others, List.map_cons]

/-- A statement the registry allows and no session, tag writer, deletion
operation, or job owns. -/
structure Unowned (c : State) (x : Wire.Event) : Prop where
  /-- The registry allows the statement. -/
  ok : Wire.Allowed c.wire x
  /-- No session owns it. -/
  sessions : ∀ a ∈ c.sessions, Refine.Upload.foreign a x = true
  /-- The tag writers do not own it. -/
  tags : Refine.Manifest.foreign x = true
  /-- The deletion operation does not own it. -/
  purge : Refine.Purge.foreign c.purge x = true
  /-- No job owns it. -/
  jobs : ∀ a ∈ c.jobs, Refine.Actions.foreign a x = true

/-- The composite after a transaction of one statement that every mechanism
but the ledger observes; the ledger's part is given. -/
def watched (tm : Timing) (c : State) (x : Wire.Event) (quota : Refine.Quota.State) : State :=
  { wire := Wire.apply c.wire x
    sessions := c.sessions.map fun a => { a with wire := Wire.apply a.wire x }
    tags := Refine.Manifest.apply c.tags (.wire x)
    quota
    purge := Refine.Purge.apply c.purge (.wire x)
    builds := c.builds.map fun a => Refine.Inventory.apply a (.wire x)
    repairs := c.repairs.map fun a => Refine.Repair.apply a (.wire x)
    jobs := c.jobs.map fun a => Refine.Actions.apply tm.job a (.wire x) }

/-- **A transaction of one unowned statement is accepted**, whatever the
ledger's part in it is, once that part is. -/
theorem turn_one (good : Good c) (un : Unowned c x)
    {actor : Option (Actor _ Refine.Quota.machine)} {quota : Refine.Quota.State}
    (hq : ledgerWatcher.part actor [x] c.quota = some quota) :
    turn tm c [x] { ledger := actor } = some (watched tm c x quota) := by
  have guarded : Wire.guard c.wire x = true := un.ok
  have hw : Wire.run c.wire [x] = some (Wire.apply c.wire x) := by
    simp only [Wire.run, guarded, ite_true]
  have hs := each_one (sessionWatcher tm.upload) x
    (fun a => { a with wire := Wire.apply a.wire x }) 0 c.sessions (by
      intro a ha
      have ok : (Wire.guard a.wire x && Refine.Upload.foreign a x) = true := by
        rw [(good.sessions a ha).1, guarded, un.sessions a ha]
        rfl
      show Refine.Upload.next tm.upload a (.wire x) = _
      simp only [Refine.Upload.next, ok, ite_true])
  have ht : tagWatcher.part none [x] c.tags = some (Refine.Manifest.apply c.tags (.wire x)) := by
    have allowed : Refine.Manifest.Allowed c.tags (.wire x) :=
      ⟨by rw [good.tags.1]; exact un.ok, un.tags⟩
    simp only [Watcher.part, Watcher.all, tagWatcher, eq_true allowed, ite_true]
  have hp : purgeWatcher.part none [x] c.purge =
      some (Refine.Purge.apply c.purge (.wire x)) := by
    have allowed : Refine.Purge.Allowed c.purge (.wire x) :=
      ⟨by rw [good.purge.1]; exact un.ok, un.purge⟩
    simp only [Watcher.part, Watcher.all, purgeWatcher, eq_true allowed, ite_true]
  have hb := each_one buildWatcher x (fun a => Refine.Inventory.apply a (.wire x)) 0 c.builds (by
    intro a ha
    have allowed : Refine.Inventory.Allowed a (.wire x) := by
      show Wire.Allowed a.wire x
      rw [(good.builds a ha).1]
      exact un.ok
    simp only [buildWatcher, eq_true allowed, ite_true])
  have hr := each_one repairWatcher x (fun a => Refine.Repair.apply a (.wire x)) 0 c.repairs (by
    intro a ha
    have allowed : Refine.Repair.Allowed a (.wire x) :=
      ⟨by rw [(good.repairs a ha).1]; exact un.ok, rfl⟩
    simp only [repairWatcher, eq_true allowed, ite_true])
  have hj := each_one (jobWatcher tm.job) x (fun a => Refine.Actions.apply tm.job a (.wire x)) 0
    c.jobs (by
      intro a ha
      have allowed : Refine.Actions.Allowed tm.job a (.wire x) :=
        ⟨by rw [(good.jobs a ha).1]; exact un.ok, un.jobs a ha⟩
      simp only [jobWatcher, eq_true allowed, ite_true])
  simp only [turn, hw, hs, ht, hq, hp, hb, hr, hj]
  rfl

/-- **The `registry` label is accepted** for a statement nobody owns, and
everybody observes it; the ledger is left as it was. -/
theorem registry_runs (good : Good w.core) (un : Unowned w.core x)
    (ledger : Refine.Quota.foreign x = true) :
    exec tm w (.registry x) =
      some
        { w with
          core := watched tm w.core x
            { w.core.quota with wire := Wire.apply w.core.quota.wire x }
          plans := planned x ++ w.plans } := by
  have hq : ledgerWatcher.part none [x] w.core.quota =
      some { w.core.quota with wire := Wire.apply w.core.quota.wire x } := by
    have ok : (Wire.guard w.core.quota.wire x && Refine.Quota.foreign x) = true := by
      rw [good.quota.1, show Wire.guard w.core.wire x = true from un.ok, ledger]
      rfl
    simp only [Watcher.part, Watcher.all, ledgerWatcher, Refine.Quota.next, ok, ite_true]
  simp only [exec, turn_one good un hq, Option.map_some]

/-- **The `finalize` label is accepted** when the registry allows the
finalize and nobody else owns it: the ledger uncharges in the same
transaction and everybody else observes. -/
theorem finalize_runs {r : Nat} (good : Good w.core) (un : Unowned w.core (.gc (.finalize r))) :
    exec tm w (.finalize r) =
      some
        { w with
          core := watched tm w.core (.gc (.finalize r))
            { wire := Wire.apply w.core.quota.wire (.gc (.finalize r))
              ledger := Refine.Quota.sweep w.core.quota.wire.reg w.core.quota.ledger } } := by
  have guarded : Wire.guard w.core.quota.wire (.gc (.finalize r)) = true := by
    rw [good.quota.1]
    exact un.ok
  have hq : ledgerWatcher.part (some (ledgerActor (.finalize r))) [.gc (.finalize r)]
      w.core.quota =
      some
        { wire := Wire.apply w.core.quota.wire (.gc (.finalize r))
          ledger := Refine.Quota.sweep w.core.quota.wire.reg w.core.quota.ledger } := by
    simp [Watcher.part, Watcher.all, ledgerActor, Refine.Quota.next, Refine.Quota.statements,
      guarded]
  simp only [exec, turn_one good un hq, Option.map_some]

/-! ## The lane of a new run -/

/-- The composite as a new collection run `r` needs it: the composite
invariant, no job for the run, and a deletion operation that has not
committed. -/
structure Lane (r : Nat) (w : World) : Prop where
  /-- The composite invariant. -/
  good : Good w.core
  /-- No job belongs to the run. -/
  jobs : ∀ a ∈ w.core.jobs, a.run ≠ r
  /-- The deletion operation has not committed. -/
  live : w.core.purge.loc.phase ≠ .committed

/-- The registry statements a collection by run `r` takes before its
finalize. -/
def Sweeps (r : Nat) : Oci.Event → Prop
  | .plan _ _ _ _ _ _ | .apply _ _ | .providerDelete _ _ _ => True
  | .dispatch r' _ | .confirm r' _ => r' = r
  | _ => False

variable {r : Nat}

/-- The deletion operation observes anything but a fence statement while it
has not committed. -/
theorem purge_observes (lane : Lane r w) :
    (w.core.purge.loc.phase != .committed) = true := by
  simp [lane.live]

/-- **The statements of a collection by a new run are nobody's.** -/
theorem Lane.unowned (lane : Lane r w) {e : Oci.Event} (kind : Sweeps r e)
    (ok : Oci.Allowed w.core.wire.reg e) :
    Unowned w.core (.gc e) ∧ Refine.Quota.foreign (.gc e) = true := by
  have guarded : Oci.guard w.core.wire.reg e = true := ok
  have live := purge_observes lane
  cases e with
  | plan r' captured candidates targets retire expires =>
    exact ⟨⟨by show (_ && _) = true; rw [guarded]; rfl, fun _ _ => rfl, rfl, live,
      fun _ _ => rfl⟩, rfl⟩
  | apply r' now =>
    exact ⟨⟨by show (_ && _) = true; rw [guarded]; rfl, fun _ _ => rfl, rfl, live,
      fun _ _ => rfl⟩, rfl⟩
  | providerDelete p d v =>
    exact ⟨⟨by show (_ && _) = true; rw [guarded]; rfl, fun _ _ => rfl, rfl, rfl,
      fun _ _ => rfl⟩, rfl⟩
  | dispatch r' i =>
    cases (show r' = r from kind)
    exact ⟨⟨by show (_ && _) = true; rw [guarded]; rfl, fun _ _ => rfl, rfl, live,
      fun a ha => by simp [Refine.Actions.foreign, Ne.symm (lane.jobs a ha)]⟩, rfl⟩
  | confirm r' i =>
    cases (show r' = r from kind)
    exact ⟨⟨by show (_ && _) = true; rw [guarded]; rfl, fun _ _ => rfl, rfl, live,
      fun a ha => by simp [Refine.Actions.foreign, Ne.symm (lane.jobs a ha)]⟩, rfl⟩
  | _ => exact False.elim kind

/-- **A statement of the collection is a composite transaction.** The
registry takes the step, the lane is kept, and the ledger is untouched. -/
theorem Lane.step (lane : Lane r w) {e : Oci.Event} (kind : Sweeps r e)
    (ok : Oci.Allowed w.core.wire.reg e) :
    ∃ w', Run tm w w' ∧ w'.core.wire.reg = Oci.apply w.core.wire.reg e ∧ Lane r w' ∧
      w'.core.quota.ledger = w.core.quota.ledger := by
  obtain ⟨un, ledger⟩ := lane.unowned kind ok
  have done := registry_runs (tm := tm) lane.good un ledger
  refine ⟨_, ⟨_, done⟩, rfl, ⟨exec_good lane.good done, ?_, ?_⟩, rfl⟩
  · intro b hb
    obtain ⟨a, ha, rfl⟩ := List.mem_map.mp hb
    exact lane.jobs a ha
  · show (Refine.Purge.follow w.core.purge (.gc e)).phase ≠ .committed
    rw [Frame.Purge.follow_phase]
    exact lane.live

/-- **The finalize of the collection is a composite transaction** in which
the ledger uncharges what the finalize removes. -/
theorem Lane.finalize (lane : Lane r w) {run : Nat}
    (ok : Oci.Allowed w.core.wire.reg (.finalize run)) :
    ∃ w', Run tm w w' ∧ w'.core.wire.reg = Oci.apply w.core.wire.reg (.finalize run) ∧
      w'.core.quota.ledger = Refine.Quota.sweep w.core.wire.reg w.core.quota.ledger := by
  have guarded : Oci.guard w.core.wire.reg (.finalize run) = true := ok
  have un : Unowned w.core (.gc (.finalize run)) :=
    ⟨by show (_ && _) = true; rw [guarded]; rfl, fun _ _ => rfl, rfl, purge_observes lane,
      fun _ _ => rfl⟩
  have done := finalize_runs (tm := tm) lane.good un
  refine ⟨_, ⟨_, done⟩, rfl, ?_⟩
  show Refine.Quota.sweep w.core.quota.wire.reg w.core.quota.ledger = _
  rw [lane.good.quota.1]

/-! ## What the uncharge returns -/

/-- The uncharge gives back at least the bytes of any reservation whose row
it removes. -/
theorem freed_ge (reg : Oci.State) :
    ∀ (rows : List Reservation) (i : Nat) (res : Reservation), rows[i]? = some res →
      Refine.Quota.removes reg res = true → res.bytes ≤ Refine.Quota.freed reg rows
  | [], _, _, found, _ => by cases found
  | first :: rest, 0, res, found, gone => by
    cases found
    simp only [Refine.Quota.freed, gone, ite_true]
    omega
  | first :: rest, i + 1, res, found, gone => by
    have later := freed_ge reg rest i res found gone
    simp only [Refine.Quota.freed]
    omega

/-- **The uncharge releases the reservation of a removed row and returns
its bytes.** If the row of a committed reservation's digest is `deleting`,
then after the uncharge the reservation is released and use has gone down
by at least the reservation's bytes (by exactly the bytes of every
reservation released, `Hub.Oci.Refine.Quota.finalize_returns`). -/
theorem sweep_returns {ledger : Oci.Quota.State} (inv : Oci.Quota.Inv ledger) {reg : Oci.State}
    {i : Nat} {res : Reservation} (found : ledger.rows[i]? = some res)
    (committed : res.phase = .committed) (gone : reg.lifecycleIs res.digest .deleting = true) :
    (Refine.Quota.sweep reg ledger).rows[i]? = some { res with phase := .released } ∧
      (Refine.Quota.sweep reg ledger).used + res.bytes ≤ ledger.used := by
  have removed : Refine.Quota.removes reg res = true := by
    simp [Refine.Quota.removes, committed, gone]
  constructor
  · show (ledger.rows.map (Refine.Quota.sweepRow reg))[i]? = _
    rw [List.getElem?_map, found, Option.map_some]
    simp [Refine.Quota.sweepRow, removed]
  · have least := freed_ge reg ledger.rows i res found removed
    have total := Refine.Quota.sweep_total reg ledger.rows
    have conserved := inv.conserved
    show ledger.used - Refine.Quota.freed reg ledger.rows + res.bytes ≤ ledger.used
    omega

/-! ## The collection -/

/-- Where a collection with its quota returned ends: the row is gone, no
placement it named holds the object, the lock and the fence are free, the
run is complete; and the reservation that was committed for the digest is
released, with use lower than `before` by at least its bytes. -/
def Returned (placed : List Nat) (r d i : Nat) (res : Reservation) (before : Nat)
    (w' : World) : Prop :=
  Collected placed r d w'.core.wire.reg ∧
    w'.core.quota.ledger.rows[i]? = some { res with phase := .released } ∧
    w'.core.quota.ledger.used + res.bytes ≤ before

/-- **A sweep in the composite can be carried to the end.** Each unfinished
action is dispatched, deleted, and confirmed by composite transactions that
leave the ledger alone, and the finalize uncharges the digest's
reservation. -/
theorem sweep_ends {placed : List Nat} {d i : Nat} {res : Reservation}
    {ledger : Oci.Quota.State} (some_ : placed ≠ []) (inv : Oci.Quota.Inv ledger)
    (found : ledger.rows[i]? = some res) (committed : res.phase = .committed)
    (isD : res.digest = d) :
    ∀ (n : Nat) (w : World) (run : Oci.Run), Lane r w → Sweeping placed r d w.core.wire.reg run →
      pending run.actions = n → w.core.quota.ledger = ledger →
      CanReach (Run tm) (Returned placed r d i res ledger.used) w := by
  intro n
  induction n using Nat.strongRecOn with
  | _ n ih =>
    intro w run lane h count same
    by_cases done : n = 0
    · obtain ⟨ok, collected, row, hb, deleting⟩ := h.last some_ (count.trans done)
      obtain ⟨w', step, reg, led⟩ := lane.finalize (tm := tm) ok
      have gone : w.core.wire.reg.lifecycleIs res.digest .deleting = true := by
        rw [isD]
        exact lifecycleIs_iff.mpr ⟨row, hb, deleting⟩
      obtain ⟨released, lower⟩ := sweep_returns inv found committed gone
      refine CanReach.after step (CanReach.now ⟨by rw [reg]; exact collected, ?_, ?_⟩)
      · rw [led, same]
        exact released
      · rw [led, same]
        exact lower
    · obtain ⟨k, a, hk, live⟩ := pending_pos run.actions (by omega)
      obtain ⟨run', ok1, ok2, ok3, h', fewer⟩ := h.round hk live
      obtain ⟨w1, step1, reg1, lane1, led1⟩ := lane.step (tm := tm) (e := .dispatch r k) rfl ok1
      rw [← reg1] at ok2 ok3 h'
      obtain ⟨w2, step2, reg2, lane2, led2⟩ := lane1.step (tm := tm)
        (e := .providerDelete a.placement a.digest a.version) trivial ok2
      rw [← reg2] at ok3 h'
      obtain ⟨w3, step3, reg3, lane3, led3⟩ := lane2.step (tm := tm) (e := .confirm r k) rfl ok3
      rw [← reg3] at h'
      exact CanReach.after step1 (CanReach.after step2 (CanReach.after step3
        (ih _ (by omega) w3 run' lane3 h' rfl (led3.trans (led2.trans (led1.trans same))))))

variable {placements : List Nat} {limit : Nat}

/-- **A garbage blob can be collected from every placement and its quota
returned.** In every reachable composite state whose registry is unlocked
and unfenced and whose deletion operation has not committed, a catalogued
row with no root and no manifest naming it has a committed reservation
carrying its size, and some continuation of composite transactions ends
with the row gone, no object on any placement the row named, the lock and
the fence free, that reservation released, and use lower by at least the
row's size. `r` is a run identity never used. -/
theorem collectable_returned (reached : Reached tm placements limit w)
    (free : w.core.wire.reg.lock = none) (unfenced : w.core.wire.reg.fence = none)
    (live : w.core.purge.loc.phase ≠ .committed) {d r : Nat} {row : Blob}
    (hb : w.core.wire.reg.blobs d = some row) (unrooted : rooted w.core.wire.reg.roots d = false)
    (orphan : w.core.wire.reg.parentsAll d (fun _ _ => false) = true)
    (fresh : w.core.wire.reg.runs r = none) :
    ∃ (i : Nat) (res : Reservation), w.core.quota.ledger.rows[i]? = some res ∧
      res.phase = .committed ∧ res.digest = d ∧ res.bytes = row.size ∧
      CanReach (Run tm) (Returned row.placed r d i res w.core.quota.ledger.used) w := by
  have good := reached.good
  have some_ : row.placed ≠ [] := Placed.reach reached.registry_run Placed.initial d row hb
  have lane : Lane r w := by
    refine ⟨good, ?_, live⟩
    intro a ha eq
    obtain ⟨run, act, hr, _⟩ := (good.jobs a ha).2.action
    rw [(good.jobs a ha).1, eq, fresh] at hr
    cases hr
  obtain ⟨i, res, found, committed, isD, bytes, _⟩ := (quota_joined good).2 d row hb
  refine ⟨i, res, found, committed, isD, bytes, ?_⟩
  obtain ⟨targets, now, deadline, run, ok1, ok2, sweeping⟩ :=
    sweep_begins good.inv free unfenced hb unrooted orphan fresh
  obtain ⟨w1, step1, reg1, lane1, led1⟩ := lane.step (tm := tm)
    (e := .plan r w.core.wire.reg.epoch [d] targets false deadline) trivial ok1
  rw [← reg1] at ok2 sweeping
  obtain ⟨w2, step2, reg2, lane2, led2⟩ := lane1.step (tm := tm) (e := .apply r now) trivial ok2
  rw [← reg2] at sweeping
  exact CanReach.after step1 (CanReach.after step2
    (sweep_ends some_ good.quota.2.1 found committed isD _ w2 run lane2 sweeping rfl
      (led2.trans led1)))

end Hub.Oci.Registry
