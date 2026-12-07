import Hub.Oci.RunRepairLeak

/-!
# Collection, exactly

`Hub.Oci.Registry.collectable_returned` says a garbage row can be collected
from an unlocked registry with use lower "by at least" the row's size, and
`Reached.collectable_from_anywhere` says it can be collected from every
reachable state, but leaves the object's bytes unaccounted for when a run
that held the lock removed the row itself. This module closes both gaps.

## Exactly the row's size

A collection by a new run in an unlocked registry removes one row. With the
lock free every row is active; the run's apply tombstones its one candidate;
each delete request marks that one row `deleting`. So at the finalize the
row of the digest is the only row that is not active (`Alone`), the ledger's
uncharge releases one reservation (a catalogued digest has exactly one
committed reservation), and use drops by that reservation's bytes, which
are the row's size: `collectable_returned_exact`.

## From every reachable state, with the bytes gone

From an arbitrary reachable state another run may hold the lock, with the
row among its candidates. That run cannot in general be driven to confirm
its deletes: an action may already be dead, may name an upload that a late
write has replaced, or may belong to a job with no claims left. What always
works is the give-up path: its open actions are recorded dead and it
finalizes (`Reached.park`). Then one of two things is true.

* The row is still there, active and still garbage (it was not a candidate,
  or no delete request was ever recorded for it and the finalize restored
  it). A new run collects it and confirms every delete.
* The finalize removed the row, because a delete request had been recorded
  for it. Its bytes were returned by the uncharge in that transaction. An
  object may remain on a placement whose action was given up; it has no row
  and no claim, and an untracked-object repair removes it
  (`Hub.Oci.Registry.leak_can_repair`).

Either way the end is the same: no row, no charge, and no object of the
digest on any placement the row named (`Reached.collectable_everywhere`).

## Why "at least" from an arbitrary state

Relative to the starting state, use is lower by at least the row's size and
not by exactly that: the finalize of a run that held the lock returns the
bytes of every row it removes, not only this one, in the same transaction.
The exact statement is the one for an unlocked registry; `Reached.park`
reaches one.

## What backs each guard

Nothing new is guarded here. Every transaction on the path is one the
registry, the ledger, the job table, the deletion operation, and a repair
plan already allow; the ledger frame facts say which of them write the
ledger (only the finalize does).

## Theorems

* `Alone.free`, `Alone.begin`, `Alone.round`: every row but the collected
  one is active, from the unlocked start through the plan, the apply, and
  each round of deletes.
* `freed_none`, `freed_only`, `sweep_returns_exactly`: the uncharge of a
  finalize that removes one row returns exactly that row's bytes.
* `ReturnedExactly.returned`: an exact return is a return in the earlier
  sense.
* `sweep_ends_exactly`: a sweep in the composite ends with use lower by
  exactly the reservation's bytes.
* `give_up_keeping`, `settle_keeping`: giving up the open actions of the run
  that holds the lock changes nothing in the registry but that run's
  actions, and nothing in the ledger.
* `collectable_returned_exact`: from an unlocked, unfenced registry a
  garbage row is collected from every placement and use drops by exactly
  its size.
* `Reached.park`: the registry can be unlocked with the row's fate known:
  removed with its bytes returned, or still garbage.
* `Reached.unfence_parked`: the fence can then be released with that kept.
* `Reached.collectable_everywhere`: from every reachable state that is not
  deleted, a garbage row can be collected with no object of its digest left
  on any placement it named, in all cases, and use lower by at least its
  size.
-/

namespace Hub.Oci.Registry

open Hub.Oci
open Hub.Oci.Quota (Reservation)

variable {tm : Timing} {w : World}

/-! ## Only the collected row is not active -/

/-- Every row other than the row of `d` is active: the run that holds the
lock, if any, has `d` as its only candidate. -/
def Alone (d : Nat) (reg : Oci.State) : Prop :=
  ∀ (m : Nat) (row : Blob), reg.blobs m = some row → m ≠ d → row.lifecycle = .active

variable {d r : Nat} {s : Oci.State}

/-- With the lock free every row is active. -/
theorem Alone.free (inv : Oci.Inv s) (free : s.lock = none) : Alone d s :=
  fun _ _ hb _ => inv.tomb.all_active free hb

/-- The plan and the apply of a run whose only candidate is `d` leave every
other row active. -/
theorem Alone.begin (alone : Alone d s) (captured : Nat) (targets : List (Nat × Nat × Nat))
    (retire : Bool) (deadline now : Nat) :
    Alone d (Oci.apply (Oci.apply s (.plan r captured [d] targets retire deadline))
      (.apply r now)) := by
  have hr : (Oci.apply s (.plan r captured [d] targets retire deadline)).runs r =
      some (Run.planned captured [d] targets retire deadline) := by
    simp [Oci.apply, Map.set]
  rw [apply_apply hr]
  intro m row hb other
  obtain ⟨before, found, rfl⟩ := Option.map_eq_some_iff.mp hb
  have was : before.lifecycle = .active := alone m before found other
  simpa [tombstoneIn, Run.planned, other] using was

/-- One round of a sweep of `d` (the delete request, the provider's delete,
the confirmation) leaves every other row active. -/
theorem Alone.round (alone : Alone d s) {i : Nat} {run : Oci.Run} {a : Action}
    (ha : s.action r i = some (run, a)) (isD : a.digest = d) :
    Alone d (Oci.apply (Oci.apply (Oci.apply s (.dispatch r i))
      (.providerDelete a.placement a.digest a.version)) (.confirm r i)) := by
  have confirm : ∀ t : Oci.State, (Oci.apply t (.confirm r i)).blobs = t.blobs := by
    intro t
    simp only [Oci.apply]
    split <;> rfl
  intro m row hb other
  rw [confirm] at hb
  have hb' : (Oci.apply s (.dispatch r i)).blobs m = some row := hb
  rw [apply_dispatch ha] at hb'
  obtain ⟨before, found, rfl⟩ := Option.map_eq_some_iff.mp hb'
  have was : before.lifecycle = .active := alone m before found other
  simpa [markDeleting, isD, other] using was

/-! ## What the uncharge returns, exactly -/

/-- The uncharge gives back nothing when it removes no row. -/
theorem freed_none (reg : Oci.State) :
    ∀ rows : List Reservation,
      (∀ (j : Nat) (res : Reservation), rows[j]? = some res →
        Refine.Quota.removes reg res = false) →
      Refine.Quota.freed reg rows = 0
  | [], _ => rfl
  | first :: rest, kept => by
    have here := kept 0 first rfl
    have later := freed_none reg rest fun j res found => kept (j + 1) res (by simpa using found)
    simp [Refine.Quota.freed, here, later]

/-- The uncharge gives back exactly the bytes of a reservation when that is
the only one whose row it removes. -/
theorem freed_only (reg : Oci.State) :
    ∀ (rows : List Reservation) (i : Nat) (res : Reservation), rows[i]? = some res →
      Refine.Quota.removes reg res = true →
      (∀ (j : Nat) (other : Reservation), rows[j]? = some other →
        Refine.Quota.removes reg other = true → j = i) →
      Refine.Quota.freed reg rows = res.bytes
  | [], _, _, found, _, _ => by cases found
  | first :: rest, 0, res, found, gone, sole => by
    cases found
    have later := freed_none reg rest fun j other found => by
      cases removed : Refine.Quota.removes reg other with
      | false => rfl
      | true => exact absurd (sole (j + 1) other (by simpa using found) removed) (by omega)
    simp [Refine.Quota.freed, gone, later]
  | first :: rest, i + 1, res, found, gone, sole => by
    have here : Refine.Quota.removes reg first = false := by
      cases removed : Refine.Quota.removes reg first with
      | false => rfl
      | true => exact absurd (sole 0 first rfl removed) (by omega)
    have later := freed_only reg rest i res (by simpa using found) gone fun j other hj removed =>
      by have := sole (j + 1) other (by simpa using hj) removed; omega
    simp [Refine.Quota.freed, here, later]

/-- **The uncharge of a run that removes one row returns exactly that row's
bytes.** If the row of a committed reservation's digest is `deleting`, every
other row is active, and no other committed reservation names the digest,
then after the uncharge the reservation is released and use is lower by
exactly its bytes. -/
theorem sweep_returns_exactly {ledger : Oci.Quota.State} (inv : Oci.Quota.Inv ledger)
    {reg : Oci.State} {i : Nat} {res : Reservation} (found : ledger.rows[i]? = some res)
    (committed : res.phase = .committed)
    (gone : reg.lifecycleIs res.digest .deleting = true) (alone : Alone res.digest reg)
    (once : ∀ (j : Nat) (other : Reservation), ledger.rows[j]? = some other →
      other.phase = .committed → other.digest = res.digest → j = i) :
    (Refine.Quota.sweep reg ledger).rows[i]? = some { res with phase := .released } ∧
      (Refine.Quota.sweep reg ledger).used + res.bytes = ledger.used := by
  have removed : Refine.Quota.removes reg res = true := by
    simp [Refine.Quota.removes, committed, gone]
  have sole : ∀ (j : Nat) (other : Reservation), ledger.rows[j]? = some other →
      Refine.Quota.removes reg other = true → j = i := by
    intro j other hj removes
    simp only [Refine.Quota.removes, Bool.and_eq_true, beq_iff_eq] at removes
    obtain ⟨row, hb, deleting⟩ := lifecycleIs_iff.mp removes.2
    refine once j other hj removes.1 ?_
    apply Classical.byContradiction
    intro differs
    rw [alone other.digest row hb differs] at deleting
    cases deleting
  refine ⟨(sweep_returns inv found committed gone).1, ?_⟩
  have exact := freed_only reg ledger.rows i res found removed sole
  have total := Refine.Quota.sweep_total reg ledger.rows
  have conserved := inv.conserved
  show ledger.used - Refine.Quota.freed reg ledger.rows + res.bytes = ledger.used
  omega

/-! ## The collection, with use lower by exactly the row's size -/

/-- Where a collection with its quota returned exactly ends: the row is
gone, no placement it named holds the object, the lock and the fence are
free, the run is complete; and the reservation that was committed for the
digest is released, with use lower than `before` by exactly its bytes. -/
def ReturnedExactly (placed : List Nat) (r d i : Nat) (res : Reservation) (before : Nat)
    (w' : World) : Prop :=
  Collected placed r d w'.core.wire.reg ∧
    w'.core.quota.ledger.rows[i]? = some { res with phase := .released } ∧
    w'.core.quota.ledger.used + res.bytes = before

/-- An exact return is a return. -/
theorem ReturnedExactly.returned {placed : List Nat} {i : Nat} {res : Reservation}
    {before : Nat} {w' : World} (h : ReturnedExactly placed r d i res before w') :
    Returned placed r d i res before w' :=
  ⟨h.1, h.2.1, Nat.le_of_eq h.2.2⟩

/-- **A sweep in the composite can be carried to the end, and returns
exactly the row's bytes.** Each unfinished action is dispatched, deleted,
and confirmed by composite transactions that leave the ledger alone; every
other row stays active throughout, so the finalize removes the one row and
its uncharge releases the one reservation. -/
theorem sweep_ends_exactly {placed : List Nat} {i : Nat} {res : Reservation}
    {ledger : Oci.Quota.State} (some_ : placed ≠ []) (inv : Oci.Quota.Inv ledger)
    (found : ledger.rows[i]? = some res) (committed : res.phase = .committed)
    (isD : res.digest = d)
    (once : ∀ (j : Nat) (other : Reservation), ledger.rows[j]? = some other →
      other.phase = .committed → other.digest = d → j = i) :
    ∀ (n : Nat) (w : World) (run : Oci.Run), Lane r w → Sweeping placed r d w.core.wire.reg run →
      Alone d w.core.wire.reg → pending run.actions = n → w.core.quota.ledger = ledger →
      CanReach (Run tm) (ReturnedExactly placed r d i res ledger.used) w := by
  intro n
  induction n using Nat.strongRecOn with
  | _ n ih =>
    intro w run lane h alone count same
    by_cases done : n = 0
    · obtain ⟨ok, collected, row, hb, deleting⟩ := h.last some_ (count.trans done)
      obtain ⟨w', step, reg, led⟩ := lane.finalize (tm := tm) ok
      have gone : w.core.wire.reg.lifecycleIs res.digest .deleting = true := by
        rw [isD]
        exact lifecycleIs_iff.mpr ⟨row, hb, deleting⟩
      obtain ⟨released, lower⟩ := sweep_returns_exactly inv found committed gone
        (by rw [isD]; exact alone) (by rw [isD]; exact once)
      refine CanReach.after step (CanReach.now ⟨by rw [reg]; exact collected, ?_, ?_⟩)
      · rw [led, same]
        exact released
      · rw [led, same]
        exact lower
    · obtain ⟨k, a, hk, live⟩ := pending_pos run.actions (by omega)
      have ha : w.core.wire.reg.action r k = some (run, a) :=
        State.action_eq.mpr ⟨h.found, hk⟩
      have alone' := alone.round ha (h.acts a (List.mem_of_getElem? hk)).1
      obtain ⟨run', ok1, ok2, ok3, h', fewer⟩ := h.round hk live
      obtain ⟨w1, step1, reg1, lane1, led1⟩ := lane.step (tm := tm) (e := .dispatch r k) rfl ok1
      rw [← reg1] at ok2 ok3 h' alone'
      obtain ⟨w2, step2, reg2, lane2, led2⟩ := lane1.step (tm := tm)
        (e := .providerDelete a.placement a.digest a.version) trivial ok2
      rw [← reg2] at ok3 h' alone'
      obtain ⟨w3, step3, reg3, lane3, led3⟩ := lane2.step (tm := tm) (e := .confirm r k) rfl ok3
      rw [← reg3] at h' alone'
      exact CanReach.after step1 (CanReach.after step2 (CanReach.after step3
        (ih _ (by omega) w3 run' lane3 h' alone' rfl
          (led3.trans (led2.trans (led1.trans same))))))

/-! ## Giving up, with the ledger in view -/

/-- **An open action of the run that holds the lock can be given up in one
transaction that leaves the ledger alone**: by its job if it has one, and
as a registry statement no mechanism owns if it has none. -/
theorem give_up_keeping (good : Good w.core) (tied : Tied w)
    (live : w.core.purge.loc.phase ≠ .committed) {r0 i : Nat} {run : Oci.Run} {a : Action}
    (held : w.core.wire.reg.lock = some r0) (hr : w.core.wire.reg.runs r0 = some run)
    (hi : run.actions[i]? = some a) (open_ : a.phase.terminal = false) :
    ∃ w', Run tm w w' ∧ w'.core.wire.reg = Oci.apply w.core.wire.reg (.giveUp r0 i) ∧
      w'.core.purge.loc.phase = w.core.purge.loc.phase ∧
      w'.core.quota.ledger = w.core.quota.ledger := by
  by_cases owned : ∃ (k : Nat) (j : Refine.Actions.State),
      w.core.jobs[k]? = some j ∧ j.run = r0 ∧ j.index = i
  · obtain ⟨k, j, found, rfl, rfl⟩ := owned
    obtain ⟨shared, agree⟩ := good.jobs j (List.mem_of_getElem? found)
    obtain ⟨run', a', hr', hi', phase⟩ := agree.action
    rw [shared, hr] at hr'
    cases hr'
    rw [hi] at hi'
    cases hi'
    have jobOpen : j.job.phase.terminal = false := by
      rw [← Refine.Actions.project_terminal, ← phase]
      exact open_
    have held' : j.wire.reg.lock = some j.run := by rw [shared]; exact held
    have guarded : Refine.Actions.rowGuard tm.job j.job (.abandon 0) = true := by
      simp [Refine.Actions.rowGuard, jobOpen]
    have ok : Refine.Actions.Allowed tm.job j (.own (.abandon 0)) :=
      Refine.Actions.ending_allowed agree held' guarded rfl
    have allowed := Refine.Actions.giveUp_ok agree held' jobOpen
    have ran := Refine.Actions.run_one_ok allowed (g := .giveUp j.run j.index) rfl
    rw [shared] at ran
    have done := turn_job (tm := tm) good found ok rfl ran
      (fun s _ => only (Frame.Upload.outside_giveUp _ s _ _))
      (only (Frame.Manifest.outside_giveUp _ _ _)) (only (Frame.Quota.outside_giveUp _ _ _))
      (only (Frame.Purge.outside_live _ live _ (by intro op h; cases h) (by intro op h; cases h)))
      (fun n b hn ne => only (Frame.Actions.outside_giveUp _ b _ _ (by
        by_cases sameRun : j.run = b.run
        · by_cases sameIndex : j.index = b.index
          · exact absurd (tied.jobs n k b j hn found (by rw [sameRun, sameIndex])) ne
          · exact .inr sameIndex
        · exact .inl sameRun)))
    exact ⟨_, ⟨_, exec_job_of_turn found done⟩, rfl, Frame.Purge.rows _ _,
      Frame.Quota.rows _ _⟩
  · have ha : w.core.wire.reg.action r0 i = some (run, a) := State.action_eq.mpr ⟨hr, hi⟩
    have guarded : Oci.guard w.core.wire.reg (.giveUp r0 i) = true := by
      simp [Oci.guard, held, ha, open_]
    have observes : (w.core.purge.loc.phase != .committed) = true := by simp [live]
    have un : Unowned w.core (.gc (.giveUp r0 i)) :=
      ⟨by show (_ && _) = true; rw [guarded]; rfl, fun _ _ => rfl, rfl, observes,
        fun b hb => by
          obtain ⟨n, hn⟩ := List.mem_iff_getElem?.mp hb
          by_cases sameRun : r0 = b.run
          · by_cases sameIndex : i = b.index
            · exact absurd ⟨n, b, hn, sameRun.symm, sameIndex.symm⟩ owned
            · simp [Refine.Actions.foreign, sameIndex]
          · simp [Refine.Actions.foreign, sameRun]⟩
    have done := registry_runs (tm := tm) good un rfl
    exact ⟨_, ⟨_, done⟩, rfl, Frame.Purge.follow_phase _ _, rfl⟩

variable {placements : List Nat} {limit : Nat}

/-- Every open action of the run that holds the lock can be given up, in the
composite, with nothing changed in the registry but that run's actions and
nothing changed in the ledger. -/
theorem settle_keeping (r0 : Nat) :
    ∀ (n : Nat) (w : World) (run : Oci.Run), Reached tm placements limit w →
      w.core.wire.reg.lock = some r0 → w.core.wire.reg.runs r0 = some run →
      pending run.actions = n →
      ∃ w' after, Star (Run tm) w w' ∧
        w'.core.wire.reg = { w.core.wire.reg with runs := w'.core.wire.reg.runs } ∧
        w'.core.wire.reg.runs r0 = some after ∧ pending after.actions = 0 ∧
        (∀ r, r ≠ r0 → w'.core.wire.reg.runs r = w.core.wire.reg.runs r) ∧
        w'.core.quota.ledger = w.core.quota.ledger := by
  intro n
  induction n using Nat.strongRecOn with
  | _ n ih =>
    intro w run reached held hr count
    by_cases done : n = 0
    · exact ⟨w, run, .refl w, rfl, hr, count.trans done, fun _ _ => rfl, rfl⟩
    · obtain ⟨i, a, hi, open_⟩ := pending_pos run.actions (by omega)
      obtain ⟨w1, step, reg, _, led⟩ := give_up_keeping (tm := tm) reached.good reached.tied
        (reached.locked_not_committed held) held hr hi open_
      have ha : w.core.wire.reg.action r0 i = some (run, a) := State.action_eq.mpr ⟨hr, hi⟩
      rw [apply_giveUp ha] at reg
      have fewer : pending (run.setPhase i a .dead).actions < n := by
        rw [← count]
        exact pending_set_lt run.actions i a hi open_
      obtain ⟨w', after, rest, reg', hr', zero, others', led'⟩ :=
        ih _ fewer w1 (run.setPhase i a .dead) (Star.tail reached step)
          (by rw [reg]; exact held) (by rw [reg]; simp [Map.set]) rfl
      refine ⟨w', after, Star.head step rest, ?_, hr', zero, ?_, led'.trans led⟩
      · rw [reg', reg]
      · intro r other
        rw [others' r other, reg]
        exact Map.set_other _ _ other

/-- **A garbage blob can be collected from every placement, and use drops by
exactly its size.** In every reachable composite state whose registry is
unlocked and unfenced and whose deletion operation has not committed, a
catalogued row with no root and no manifest naming it has a committed
reservation carrying its size, and some continuation of composite
transactions ends with the row gone, no object on any placement the row
named, the lock and the fence free, that reservation released, and use lower
by exactly the row's size: nothing else is returned and nothing of the row
is left charged. `r` is a run identity never used. -/
theorem collectable_returned_exact (reached : Reached tm placements limit w)
    (free : w.core.wire.reg.lock = none) (unfenced : w.core.wire.reg.fence = none)
    (live : w.core.purge.loc.phase ≠ .committed) {row : Blob}
    (hb : w.core.wire.reg.blobs d = some row) (unrooted : rooted w.core.wire.reg.roots d = false)
    (orphan : w.core.wire.reg.parentsAll d (fun _ _ => false) = true)
    (fresh : w.core.wire.reg.runs r = none) :
    ∃ (i : Nat) (res : Reservation), w.core.quota.ledger.rows[i]? = some res ∧
      res.phase = .committed ∧ res.digest = d ∧ res.bytes = row.size ∧
      CanReach (Run tm) (ReturnedExactly row.placed r d i res w.core.quota.ledger.used) w := by
  have good := reached.good
  have some_ : row.placed ≠ [] := Placed.reach reached.registry_run Placed.initial d row hb
  have lane : Lane r w := by
    refine ⟨good, ?_, live⟩
    intro a ha eq
    obtain ⟨run, act, hr, _⟩ := (good.jobs a ha).2.action
    rw [(good.jobs a ha).1, eq, fresh] at hr
    cases hr
  obtain ⟨i, res, found, committed, isD, bytes, once⟩ := (quota_joined good).2 d row hb
  refine ⟨i, res, found, committed, isD, bytes, ?_⟩
  obtain ⟨targets, now, deadline, run, ok1, ok2, sweeping⟩ :=
    sweep_begins good.inv free unfenced hb unrooted orphan fresh
  have alone : Alone d (Oci.apply (Oci.apply w.core.wire.reg
      (.plan r w.core.wire.reg.epoch [d] targets false deadline)) (.apply r now)) :=
    (Alone.free good.inv free).begin _ _ _ _ _
  obtain ⟨w1, step1, reg1, lane1, led1⟩ := lane.step (tm := tm)
    (e := .plan r w.core.wire.reg.epoch [d] targets false deadline) trivial ok1
  rw [← reg1] at ok2 sweeping alone
  obtain ⟨w2, step2, reg2, lane2, led2⟩ := lane1.step (tm := tm) (e := .apply r now) trivial ok2
  rw [← reg2] at sweeping alone
  exact CanReach.after step1 (CanReach.after step2
    (sweep_ends_exactly some_ good.quota.2.1 found committed isD once _ w2 run lane2 sweeping
      alone rfl (led2.trans led1)))

/-! ## Parking the registry: unlocked, with the row's fate known -/

/-- Where the path to an unlocked registry leaves a garbage row of digest
`d`, relative to a starting use of `before`: the lock is free, the registry
is not deleted, the run identity `r` is unused, no claim is held on the
digest, and either a finalize on the way removed the row and returned its
bytes, or the row is still garbage with the placements and the size of
`row`. Use never rose on the way. -/
structure Parked (d r : Nat) (row : Blob) (before : Nat) (w : World) : Prop where
  /-- The collection lock is free. -/
  free : w.core.wire.reg.lock = none
  /-- The registry is not deleted. -/
  live : w.core.purge.loc.phase ≠ .committed
  /-- The run identity is unused. -/
  fresh : w.core.wire.reg.runs r = none
  /-- No session holds a claim on the digest. -/
  unclaimed : w.core.wire.reg.claims d = none
  /-- The row is gone and its bytes are returned, or it is still garbage. -/
  fate : (w.core.wire.reg.blobs d = none ∧ w.core.quota.ledger.used + row.size ≤ before) ∨
    (w.core.quota.ledger.used ≤ before ∧
      ∃ now, w.core.wire.reg.blobs d = some now ∧ now.placed = row.placed ∧
        now.size = row.size ∧ rooted w.core.wire.reg.roots d = false ∧
        w.core.wire.reg.parentsAll d (fun _ _ => false) = true)

variable {row : Blob}

/-- **The registry can be unlocked with the row's fate known.** From any
reachable state that is not deleted, the run that holds the lock, if there
is one, gives up its open actions and finalizes. If its finalize removes the
row of the garbage digest, the uncharge in that transaction returns the
row's bytes; otherwise the row is still garbage. No claim on the digest
appears, and use does not rise. -/
theorem Reached.park (reached : Reached tm placements limit w)
    (live : w.core.purge.loc.phase ≠ .committed)
    (hb : w.core.wire.reg.blobs d = some row) (unrooted : rooted w.core.wire.reg.roots d = false)
    (orphan : w.core.wire.reg.parentsAll d (fun _ _ => false) = true)
    (fresh : w.core.wire.reg.runs r = none) :
    ∃ w', Star (Run tm) w w' ∧ Parked d r row w.core.quota.ledger.used w' := by
  have good := reached.good
  have unclaimed : w.core.wire.reg.claims d = none := by
    cases claimed : w.core.wire.reg.claims d with
    | none => rfl
    | some wrote =>
      rw [good.inv.store.claim_fresh d wrote claimed] at hb
      cases hb
  cases held : w.core.wire.reg.lock with
  | none =>
    exact ⟨w, .refl w, held, live, fresh, unclaimed,
      .inr ⟨Nat.le_refl _, row, hb, rfl, rfl, unrooted, orphan⟩⟩
  | some r0 =>
    obtain ⟨run, hr, _⟩ := lock_has_live_run good.inv held
    have other : r ≠ r0 := by
      rintro rfl
      rw [fresh] at hr
      cases hr
    -- Give up every open action.
    obtain ⟨w1, after, star, reg1, hr1, zero, others1, led1⟩ :=
      settle_keeping (tm := tm) r0 _ w run reached held hr rfl
    have reached1 : Reached tm placements limit w1 := Star.trans reached star
    have good1 := reached1.good
    have held1 : w1.core.wire.reg.lock = some r0 := by rw [reg1]; exact held
    have live1 := reached1.locked_not_committed held1
    have blobs1 : w1.core.wire.reg.blobs = w.core.wire.reg.blobs := by rw [reg1]
    have kept1 : Kept d r row True w1.core.wire.reg :=
      (⟨fresh, .inr ⟨row, hb, rfl, rfl, unrooted, orphan⟩⟩ :
        Kept d r row True w.core.wire.reg).same blobs1 (by rw [reg1]) (by rw [reg1])
        ((others1 r other).trans fresh)
    -- Finalize, with the ledger's uncharge.
    have guarded : Oci.guard w1.core.wire.reg (.finalize r0) = true := by
      simp only [Oci.guard, held1, hr1, beq_self_eq_true, Bool.true_and]
      exact pending_zero after.actions zero
    have observes : (w1.core.purge.loc.phase != .committed) = true := by simp [live1]
    have un : Unowned w1.core (.gc (.finalize r0)) :=
      ⟨by show (_ && _) = true; rw [guarded]; rfl, fun _ _ => rfl, rfl, observes,
        fun _ _ => rfl⟩
    have done := finalize_runs (tm := tm) good1 un
    have kept2 := kept1.finalize trivial hr1
    have after2 := apply_finalize hr1
    have ledger2 : Refine.Quota.sweep w1.core.quota.wire.reg w1.core.quota.ledger =
        Refine.Quota.sweep w1.core.wire.reg w.core.quota.ledger := by
      rw [good1.quota.1, led1]
    refine ⟨_, Star.tail star ⟨_, done⟩, ?_, ?_, kept2.fresh, ?_, ?_⟩
    · show (Oci.apply w1.core.wire.reg (.finalize r0)).lock = none
      rw [after2]
    · show (Refine.Purge.follow w1.core.purge (.gc (.finalize r0))).phase ≠ .committed
      rw [Frame.Purge.follow_phase]
      exact live1
    · show (Oci.apply w1.core.wire.reg (.finalize r0)).claims d = none
      rw [after2]
      show w1.core.wire.reg.claims d = none
      rw [reg1]
      exact unclaimed
    · show ((Oci.apply w1.core.wire.reg (.finalize r0)).blobs d = none ∧
          (Refine.Quota.sweep w1.core.quota.wire.reg w1.core.quota.ledger).used + row.size ≤
            w.core.quota.ledger.used) ∨
        ((Refine.Quota.sweep w1.core.quota.wire.reg w1.core.quota.ledger).used ≤
            w.core.quota.ledger.used ∧ _)
      rw [ledger2]
      rcases kept2.row with ⟨gone, _⟩ | still
      · -- The finalize removed the row, so the row was `deleting`.
        obtain ⟨i, res, found, committed, isD, bytes, _⟩ := (Registry.quota_joined good).2 d row hb
        have hb1 : w1.core.wire.reg.blobs d = some row := by rw [blobs1]; exact hb
        have deleting : row.lifecycle = .deleting := by
          apply Classical.byContradiction
          intro alive
          rw [after2] at gone
          have stays := settle_keeps hb1 alive
          rw [show settle w1.core.wire.reg.blobs d = none from gone] at stays
          cases stays
        have marked : w1.core.wire.reg.lifecycleIs res.digest .deleting = true := by
          rw [isD]
          exact lifecycleIs_iff.mpr ⟨row, hb1, deleting⟩
        have lower := (sweep_returns good.quota.2.1 found committed marked).2
        exact .inl ⟨gone, by rw [← bytes]; exact lower⟩
      · exact .inr ⟨Nat.sub_le _ _, still⟩

/-- **A parked registry can be unfenced**, with everything `Parked` says
kept: the deletion operation, if it holds the fence, fails and releases
it. -/
theorem Reached.unfence_parked (reached : Reached tm placements limit w) {before : Nat}
    (parked : Parked d r row before w) :
    ∃ w', Star (Run tm) w w' ∧ Parked d r row before w' ∧ w'.core.wire.reg.fence = none := by
  have good := reached.good
  by_cases fenced : w.core.purge.loc.phase = .fenced
  · have ok := Refine.Purge.fail_allowed good.purge.2
      (by simp [Oci.Purge.Allowed, Oci.Purge.guard, fenced])
    obtain ⟨wire, ran, step⟩ := run_purge (tm := tm) good ok rfl rfl
      (others_fenceRelease w.core Refine.Purge.op)
    have landed : wire = Wire.apply w.core.wire (.gc (.fenceRelease Refine.Purge.op)) :=
      run_one ran
    subst landed
    obtain ⟨free, _, fresh, unclaimed, fate⟩ := parked
    refine ⟨_, .single step, ⟨free, ?_, fresh, unclaimed, ?_⟩, rfl⟩
    · show (Refine.Purge.apply w.core.purge (.own .fail)).loc.phase ≠ .committed
      intro committed
      cases committed
    · show (w.core.wire.reg.blobs d = none ∧
          (Frame.Quota.observer.afters _ w.core.quota).ledger.used + row.size ≤ before) ∨
        ((Frame.Quota.observer.afters _ w.core.quota).ledger.used ≤ before ∧
          ∃ now, w.core.wire.reg.blobs d = some now ∧ now.placed = row.placed ∧
            now.size = row.size ∧ rooted w.core.wire.reg.roots d = false ∧
            w.core.wire.reg.parentsAll d (fun _ _ => false) = true)
      rw [Frame.Quota.rows]
      exact fate
  · refine ⟨w, .refl w, parked, ?_⟩
    have unfenced := Refine.Purge.registry_unfenced good.purge.2 fenced
    rw [good.purge.1] at unfenced
    exact unfenced

/-! ## Collection from every reachable state -/

/-- Where a collection ends, in all cases: the row is gone and the
organization is not charged for it, the lock and the fence are free
(`Settled`), no placement of `placed` holds an object of the digest, and
use is lower than `before` by at least `size`. -/
def Cleared (d : Nat) (placed : List Nat) (size before : Nat) (w' : World) : Prop :=
  Settled d w' ∧ (∀ p ∈ placed, w'.core.wire.reg.store p d = none) ∧
    w'.core.quota.ledger.used + size ≤ before

/-- **A garbage blob can be collected from every reachable state, with its
bytes gone from every placement.** In any reachable composite state whose
deletion operation has not committed, a catalogued row with no root and no
manifest naming it can be collected: some continuation of composite
transactions ends with the row gone, the lock and the fence free, no
committed reservation for the digest, no object of the digest on any
placement the row named, and use lower by at least the row's size.

The continuation is the design's own: a run that holds the lock gives up its
open actions and finalizes; the fence, if held, is released. If the row is
still there it is collected by a new run `r`, which confirms every delete.
If the finalize of the run that held the lock removed the row, that run may
have left the object behind on a placement whose action it gave up: an
untracked-object repair then removes it.

Use is lower by *at least* the row's size because a run that held the lock
at the start returns, in its finalize, the bytes of every row it removes,
not only this one. From an unlocked registry the drop is exactly the row's
size (`collectable_returned_exact`). `r` is a run identity unused in the
starting state. -/
theorem Reached.collectable_everywhere (reached : Reached tm placements limit w)
    (live : w.core.purge.loc.phase ≠ .committed)
    (hb : w.core.wire.reg.blobs d = some row) (unrooted : rooted w.core.wire.reg.roots d = false)
    (orphan : w.core.wire.reg.parentsAll d (fun _ _ => false) = true)
    (fresh : w.core.wire.reg.runs r = none) :
    CanReach (Run tm) (Cleared d row.placed row.size w.core.quota.ledger.used) w := by
  obtain ⟨w1, star1, parked1⟩ := reached.park live hb unrooted orphan fresh
  have reached1 : Reached tm placements limit w1 := Star.trans reached star1
  obtain ⟨w2, star2, parked2, unfenced2⟩ := reached1.unfence_parked parked1
  have reached2 : Reached tm placements limit w2 := Star.trans reached1 star2
  obtain ⟨free2, live2, fresh2, unclaimed2, fate2⟩ := parked2
  rcases fate2 with ⟨gone, lower⟩ | ⟨lower, now, hb2, placed, size, unrooted2, orphan2⟩
  · -- The row is gone; what its run left behind is repaired.
    obtain ⟨u, star3, scrubbed⟩ := leak_can_repair (tm := tm) reached2.good free2 unfenced2
      live2 gone unclaimed2 row.placed
    have gone3 : u.core.wire.reg.blobs d = none := by rw [scrubbed.reg]; exact gone
    refine ⟨u, (star1.trans star2).trans star3,
      ⟨gone3, by rw [scrubbed.reg]; exact free2, by rw [scrubbed.reg]; exact unfenced2,
        no_charge scrubbed.good gone3⟩, scrubbed.gone, ?_⟩
    rw [scrubbed.ledger]
    exact lower
  · -- The row is still garbage; a new run collects it.
    obtain ⟨i, res, _, _, _, bytes, ⟨u, star3, collected, _, exact⟩⟩ :=
      collectable_returned_exact reached2 free2 unfenced2 live2 hb2 unrooted2 orphan2 fresh2
    have reached3 : Reached tm placements limit u := Star.trans reached2 star3
    obtain ⟨gone, free3, unfenced3, absent, _⟩ := collected
    refine ⟨u, (star1.trans star2).trans star3,
      ⟨gone, free3, unfenced3, no_charge reached3.good gone⟩,
      by rw [← placed]; exact absent, ?_⟩
    rw [bytes, size] at exact
    omega

end Hub.Oci.Registry
