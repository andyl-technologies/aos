import Hub.Oci.RunCollect
import Hub.Oci.RunExitActions
import Hub.Oci.RunExitPurge
import Hub.Oci.RunFence

/-!
# Collecting a garbage blob from any reachable state

`Hub.Oci.Registry.collectable_returned` collects a garbage blob, with its
quota returned, from a composite state whose registry is unlocked and
unfenced. This module removes those two conditions: it starts from **any**
reachable composite state.

## The path

1. **Unlock.** If a collection run holds the lock, each of its open actions
   is given up (by its job where it has one) and the run is finalized with
   the ledger. None of those transactions adds a root, a row, or a run, so
   the blob is still garbage afterwards, unless that very finalize removed
   its row: the run that held the lock was already collecting it.
2. **Unfence.** If the deletion operation holds the fence, it fails, which
   releases the fence and changes nothing else in the registry.
3. **Collect.** The registry is now unlocked and unfenced, and
   `collectable_returned` applies to the row that is still there.

`Kept` is what steps 1 and 2 carry: the run identity chosen for the new
collection is still unused, and the digest's row is either gone or is still
a row on the same placements, of the same size, with no root and no
manifest naming it.

## What the end state says

In every case the end state has no row for the digest, a free lock, a free
fence, and no committed reservation for the digest (`Settled`): the
organization is no longer charged for it. When the new collection ran, no
placement the row named holds the object. When instead the run that held
the lock at the start removed the row, that run's own record says what it
deleted and what it gave up on (`Hub.Oci.finalize_accounts`); the exit used
here gives its open actions up, so this module does not claim the bytes are
gone in that case, and says so in the statement: the second disjunct of
`collectable_from_anywhere` is available only when the lock was held at the
start.

## Hypotheses that remain

* `fresh`: a run identity that is unused **in the starting state**. Runs
  live in a total map, so freshness is not derivable; the path creates no
  run before the new collection, so one identity chosen at the start is
  enough.
* `live`: the deletion operation has not committed. A committed operation
  observes only provider deletes, so no collection can run in a deleted
  registry. (Its placements hold nothing by then:
  `Hub.Oci.Registry.deleted_stays_empty`.)

## Theorems

* `Kept.same`, `Kept.giveUp`, `Kept.finalize`, `Kept.unfence`: the carried
  fact survives the transactions of the path.
* `settle_carrying`, `finalize_carrying`, `unlock_carrying`: an applying run
  is brought to its end with the fact carried.
* `unfence_carrying`: the fence is released with the fact carried.
* `no_charge`: a digest with no row has no committed reservation.
* `Reached.collectable_from_anywhere`: the exit from every reachable state.
-/

namespace Hub.Oci.Registry

open Hub.Oci
open Hub.Oci.Quota (Reservation)

variable {tm : Timing} {placements : List Nat} {limit : Nat}

/-! ## The carried fact -/

/-- What the path to an unlocked, unfenced registry keeps true of a garbage
row: the run identity `r` is unused, and the row of `d` is gone or is still
garbage on the placements and of the size of `row`. `go` is the condition
under which the path may have removed the row. -/
structure Kept (d r : Nat) (row : Blob) (go : Prop) (reg : Oci.State) : Prop where
  /-- The run identity is unused. -/
  fresh : reg.runs r = none
  /-- The row is gone, which only a finalize on the path can cause (`go`
  records that one was possible), or it is still garbage. -/
  row : (reg.blobs d = none ∧ go) ∨
    ∃ now, reg.blobs d = some now ∧ now.placed = row.placed ∧ now.size = row.size ∧
      rooted reg.roots d = false ∧ reg.parentsAll d (fun _ _ => false) = true

variable {d r : Nat} {row : Blob} {go : Prop} {s t : Oci.State}

/-- The fact depends only on the rows, the roots, the list of catalogued
digests, and the run identity. -/
theorem Kept.same (kept : Kept d r row go s) (blobs : t.blobs = s.blobs) (roots : t.roots = s.roots)
    (known : t.known = s.known) (fresh : t.runs r = none) : Kept d r row go t := by
  refine ⟨fresh, ?_⟩
  have parents : t.parentsAll d (fun _ _ => false) = s.parentsAll d (fun _ _ => false) := by
    unfold State.parentsAll
    rw [blobs, known]
  rw [blobs, roots, parents]
  exact kept.row

/-- Giving up an action of another run keeps the fact. -/
theorem Kept.giveUp (kept : Kept d r row go s) {r0 i : Nat} {run : Oci.Run} {a : Action}
    (ha : s.action r0 i = some (run, a)) : Kept d r row go (apply s (.giveUp r0 i)) := by
  rw [apply_giveUp ha]
  refine kept.same rfl rfl rfl ?_
  have hr : s.runs r0 = some run := (State.action_eq.mp ha).1
  have other : r ≠ r0 := by
    rintro rfl
    rw [kept.fresh] at hr
    cases hr
  exact (Map.set_other _ _ other).trans kept.fresh

/-- Finalizing another run keeps the fact: the row is removed, or it is
still garbage. -/
theorem Kept.finalize (kept : Kept d r row go s) (may : go) {r0 : Nat} {run : Oci.Run}
    (hr : s.runs r0 = some run) : Kept d r row go (apply s (.finalize r0)) := by
  rw [apply_finalize hr]
  have other : r ≠ r0 := by
    rintro rfl
    rw [kept.fresh] at hr
    cases hr
  refine ⟨(Map.set_other _ _ other).trans kept.fresh, ?_⟩
  show (settle s.blobs d = none ∧ go) ∨ ∃ now, settle s.blobs d = some now ∧ _
  rcases kept.row with ⟨gone, _⟩ | ⟨now, hb, placed, size, unrooted, orphan⟩
  · exact .inl ⟨by simp [settle, gone], may⟩
  · by_cases deleting : now.lifecycle = .deleting
    · exact .inl ⟨by simp [settle, hb, deleting], may⟩
    · refine .inr ⟨_, settle_keeps hb deleting, placed, size, unrooted, ?_⟩
      unfold State.parentsAll at orphan ⊢
      refine List.all_eq_true.mpr fun m hm => ?_
      have before := List.all_eq_true.mp orphan m hm
      show (match settle s.blobs m with
        | some parent => !parent.children.contains d || false
        | none => true) = true
      cases after : settle s.blobs m with
      | none => rfl
      | some parent =>
        obtain ⟨old, hold, _, rfl⟩ := settle_some after
        rw [hold] at before
        exact before

/-- Releasing the fence keeps the fact. -/
theorem Kept.unfence (kept : Kept d r row go s) (op : Nat) :
    Kept d r row go (apply s (.fenceRelease op)) :=
  kept.same rfl rfl rfl kept.fresh

/-! ## Unlocking with the fact carried -/

/-- Every open action of the run that holds the lock can be given up, in
the composite, with the fact carried. The lock stays with the run. -/
theorem settle_carrying (r0 : Nat) :
    ∀ (n : Nat) (w : World) (run : Oci.Run), Reached tm placements limit w →
      w.core.wire.reg.lock = some r0 → w.core.wire.reg.runs r0 = some run →
      pending run.actions = n → Kept d r row go w.core.wire.reg →
      ∃ w' after, Star (Run tm) w w' ∧ w'.core.wire.reg.lock = some r0 ∧
        w'.core.wire.reg.fence = w.core.wire.reg.fence ∧
        w'.core.wire.reg.runs r0 = some after ∧ pending after.actions = 0 ∧
        Kept d r row go w'.core.wire.reg := by
  intro n
  induction n using Nat.strongRecOn with
  | _ n ih =>
    intro w run reached held hr count kept
    by_cases done : n = 0
    · exact ⟨w, run, .refl w, held, rfl, hr, count.trans done, kept⟩
    · obtain ⟨i, a, hi, open_⟩ := pending_pos run.actions (by omega)
      obtain ⟨w1, step, reg, _⟩ := give_up_one (tm := tm) reached.good reached.tied
        (reached.locked_not_committed held) held hr hi open_
      have ha : w.core.wire.reg.action r0 i = some (run, a) := State.action_eq.mpr ⟨hr, hi⟩
      have kept1 : Kept d r row go w1.core.wire.reg := by
        rw [reg]
        exact kept.giveUp ha
      rw [apply_giveUp ha] at reg
      have fewer : pending (run.setPhase i a .dead).actions < n := by
        rw [← count]
        exact pending_set_lt run.actions i a hi open_
      obtain ⟨w', after, rest, held', fence', hr', zero, kept'⟩ :=
        ih _ fewer w1 (run.setPhase i a .dead) (Star.tail reached step)
          (by rw [reg]; exact held) (by rw [reg]; simp [Map.set]) rfl kept1
      exact ⟨w', after, Star.head step rest, held', fence'.trans (by rw [reg]), hr', zero,
        kept'⟩

/-- A run with no open action can be finalized, in the composite, with the
fact carried: the lock is released, the fence is as it was, and the
deletion operation's phase is as it was. -/
theorem finalize_carrying {w : World} (reached : Reached tm placements limit w) {r0 : Nat}
    {run : Oci.Run} (held : w.core.wire.reg.lock = some r0)
    (hr : w.core.wire.reg.runs r0 = some run)
    (zero : pending run.actions = 0) (may : go) (kept : Kept d r row go w.core.wire.reg) :
    ∃ w', Run tm w w' ∧ w'.core.wire.reg.lock = none ∧
      w'.core.wire.reg.fence = w.core.wire.reg.fence ∧
      w'.core.purge.loc.phase = w.core.purge.loc.phase ∧ Kept d r row go w'.core.wire.reg := by
  have good := reached.good
  have live := reached.locked_not_committed held
  have guarded : Oci.guard w.core.wire.reg (.finalize r0) = true := by
    simp only [Oci.guard, held, hr, beq_self_eq_true, Bool.true_and]
    exact pending_zero run.actions zero
  have observes : (w.core.purge.loc.phase != .committed) = true := by simp [live]
  have un : Unowned w.core (.gc (.finalize r0)) :=
    ⟨by show (_ && _) = true; rw [guarded]; rfl, fun _ _ => rfl, rfl, observes,
      fun _ _ => rfl⟩
  have done := finalize_runs (tm := tm) good un
  refine ⟨_, ⟨_, done⟩, ?_, ?_, ?_, ?_⟩
  · show (Oci.apply w.core.wire.reg (.finalize r0)).lock = none
    rw [apply_finalize hr]
  · show (Oci.apply w.core.wire.reg (.finalize r0)).fence = _
    rw [apply_finalize hr]
  · show (Refine.Purge.follow w.core.purge (.gc (.finalize r0))).phase = _
    exact Frame.Purge.follow_phase _ _
  · show Kept d r row go (Oci.apply w.core.wire.reg (.finalize r0))
    exact kept.finalize may hr

/-- **The registry can be unlocked with the fact carried.** From any
reachable state, some continuation ends with the lock free, the deletion
operation not committed, and the row gone or still garbage. -/
theorem unlock_carrying {w : World} (reached : Reached tm placements limit w)
    (live : w.core.purge.loc.phase ≠ .committed) (kept : Kept d r row go w.core.wire.reg)
    (may : w.core.wire.reg.lock.isSome = true → go) :
    ∃ w', Star (Run tm) w w' ∧ w'.core.wire.reg.lock = none ∧
      w'.core.purge.loc.phase ≠ .committed ∧ Kept d r row go w'.core.wire.reg := by
  cases held : w.core.wire.reg.lock with
  | none => exact ⟨w, .refl w, held, live, kept⟩
  | some r0 =>
    obtain ⟨run, hr, _⟩ := lock_has_live_run reached.good.inv held
    obtain ⟨w1, after, star, held1, _, hr1, zero, kept1⟩ :=
      settle_carrying (tm := tm) r0 _ w run reached held hr rfl kept
    have reached1 : Reached tm placements limit w1 := Star.trans reached star
    obtain ⟨w2, step, free, _, phase, kept2⟩ := finalize_carrying reached1 held1 hr1 zero
      (may (by rw [held]; rfl)) kept1
    refine ⟨w2, Star.tail star step, free, ?_, kept2⟩
    rw [phase]
    exact reached1.locked_not_committed held1

/-! ## Unfencing with the fact carried -/

/-- **The fence can be released with the fact carried.** From a reachable
state whose lock is free, some continuation ends with the lock and the
fence free, the deletion operation not committed, and the row gone or still
garbage. -/
theorem unfence_carrying {w : World} (reached : Reached tm placements limit w)
    (free : w.core.wire.reg.lock = none) (live : w.core.purge.loc.phase ≠ .committed)
    (kept : Kept d r row go w.core.wire.reg) :
    ∃ w', Star (Run tm) w w' ∧ w'.core.wire.reg.lock = none ∧ w'.core.wire.reg.fence = none ∧
      w'.core.purge.loc.phase ≠ .committed ∧ Kept d r row go w'.core.wire.reg := by
  have good := reached.good
  by_cases fenced : w.core.purge.loc.phase = .fenced
  · have ok := Refine.Purge.fail_allowed good.purge.2
      (by simp [Oci.Purge.Allowed, Oci.Purge.guard, fenced])
    obtain ⟨wire, _, step⟩ := run_purge (tm := tm) good ok rfl rfl
      (others_fenceRelease w.core Refine.Purge.op)
    have shared := (Good.run (.single step) good).purge.1
    have after :=
      (Refine.Purge.own_wire_one (x := .gc (.fenceRelease Refine.Purge.op)) rfl ok).2
    have reg : (Refine.Purge.apply w.core.purge (.own .fail)).wire.reg =
        Oci.apply w.core.wire.reg (.fenceRelease Refine.Purge.op) := by
      rw [after, good.purge.1]
      rfl
    refine ⟨_, .single step, ?_, ?_, ?_, ?_⟩
    · rw [← shared]
      show (Refine.Purge.apply w.core.purge (.own .fail)).wire.reg.lock = none
      rw [reg]
      exact free
    · rw [← shared]
      show (Refine.Purge.apply w.core.purge (.own .fail)).wire.reg.fence = none
      rw [reg]
      rfl
    · show (Refine.Purge.apply w.core.purge (.own .fail)).loc.phase ≠ .committed
      intro committed
      cases committed
    · rw [← shared]
      show Kept d r row go (Refine.Purge.apply w.core.purge (.own .fail)).wire.reg
      rw [reg]
      exact kept.unfence _
  · refine ⟨w, .refl w, free, ?_, live, kept⟩
    have unfenced := Refine.Purge.registry_unfenced good.purge.2 fenced
    rw [good.purge.1] at unfenced
    exact unfenced

/-! ## The exit -/

/-- The organization is no longer charged for a digest whose row is gone,
and nothing holds the registry: the lock and the fence are free. -/
def Settled (d : Nat) (w : World) : Prop :=
  w.core.wire.reg.blobs d = none ∧ w.core.wire.reg.lock = none ∧
    w.core.wire.reg.fence = none ∧
    ∀ (i : Nat) (res : Reservation), w.core.quota.ledger.rows[i]? = some res →
      res.phase = .committed → res.digest ≠ d

/-- A digest with no row has no committed reservation. -/
theorem no_charge {w : World} (good : Good w.core) (gone : w.core.wire.reg.blobs d = none)
    (i : Nat) (res : Reservation) (found : w.core.quota.ledger.rows[i]? = some res)
    (committed : res.phase = .committed) : res.digest ≠ d := by
  rintro rfl
  obtain ⟨now, hb, _⟩ := good.quota.2.2.charged i res found committed
  rw [good.quota.1, gone] at hb
  cases hb

/-- **A garbage blob can be collected from every reachable state.** In any
reachable composite state whose deletion operation has not committed, a
catalogued row with no root and no manifest naming it can be collected:
some continuation of composite transactions ends with the row gone, the
lock and the fence free, and no committed reservation for the digest, so
its quota is returned. No placement the row named holds the object, except
possibly when a run that held the lock at the start removed the row itself;
that run's record accounts for its bytes. `r` is a run identity unused in
the starting state. -/
theorem Reached.collectable_from_anywhere {w : World} (reached : Reached tm placements limit w)
    (live : w.core.purge.loc.phase ≠ .committed)
    (hb : w.core.wire.reg.blobs d = some row) (unrooted : rooted w.core.wire.reg.roots d = false)
    (orphan : w.core.wire.reg.parentsAll d (fun _ _ => false) = true)
    (fresh : w.core.wire.reg.runs r = none) :
    CanReach (Run tm)
      (fun w' => Settled d w' ∧
        ((∀ p ∈ row.placed, w'.core.wire.reg.store p d = none) ∨
          w.core.wire.reg.lock.isSome = true)) w := by
  have kept : Kept d r row (w.core.wire.reg.lock.isSome = true) w.core.wire.reg :=
    ⟨fresh, .inr ⟨row, hb, rfl, rfl, unrooted, orphan⟩⟩
  obtain ⟨w1, star1, free1, live1, kept1⟩ := unlock_carrying reached live kept id
  have reached1 : Reached tm placements limit w1 := Star.trans reached star1
  obtain ⟨w2, star2, free2, unfenced2, live2, kept2⟩ :=
    unfence_carrying reached1 free1 live1 kept1
  have reached2 : Reached tm placements limit w2 := Star.trans reached1 star2
  rcases kept2.row with ⟨gone, held⟩ | ⟨now, hb2, placed, _, unrooted2, orphan2⟩
  · exact ⟨w2, star1.trans star2, ⟨gone, free2, unfenced2, no_charge reached2.good gone⟩,
      .inr held⟩
  · obtain ⟨i, res, _, _, _, _, ⟨u, star3, collected, _, _⟩⟩ :=
      collectable_returned reached2 free2 unfenced2 live2 hb2 unrooted2 orphan2 kept2.fresh
    have reached3 : Reached tm placements limit u := Star.trans reached2 star3
    obtain ⟨gone, free3, unfenced3, absent, _⟩ := collected
    exact ⟨u, (star1.trans star2).trans star3,
      ⟨gone, free3, unfenced3, no_charge reached3.good gone⟩, .inl (by rw [← placed]; exact absent)⟩

end Hub.Oci.Registry
