import Hub.Oci.Liveness
import Hub.Sql.WriteSkew

/-!
# The OCI registry: three weaker designs and their failures

Each section takes one rule of the protocol away, as the same steps with one
extra or one missing, and exhibits a run that ends somewhere the protocol
never goes.

## A lock check that is not backed

The protocol keeps the lock and the fence on the state row every writer
compares and advances. Keeping the lock as a row of another table, and
having the writer evaluate `NOT EXISTS (SELECT 1 FROM oci_gc_registry_locks
...)` inside its update of the state row, reads the same in a
one-transaction-at-a-time database and is not the same under statement
snapshots. `Hub.Sql.WriteSkew.writeSkew_reached` is that schedule in the
shape the Hub has it: the writer's absence check is evaluated from a snapshot
taken before the collector's insert committed, and the row it updates was not
changed by the collector in a way its predicate looks at, so both commit.

The outcome, in registry terms, is a catalog-affecting writer that commits
while a run holds the lock. `StaleStep` adds exactly that step (a tag written
with no lock check) and `stale_lock_deletes_tagged` runs it: the run had
already tombstoned the digest, the tag lands, the run deletes the object and
removes the row, and the registry is left with a tag naming a digest that is
neither catalogued nor stored. With the backed check the same tag is refused
(`Hub.Oci.apply_defeats_writer`) and the state is unreachable
(`Hub.Oci.reachable_present`).

## A grace stamp written on its own

The protocol writes `unreferenced_since` only in the transaction that
removes the last root, and clears it only in the transaction that adds one.
A planner that finds an unrooted row without a stamp and writes one in a
separate statement, from a root set it read earlier, can stamp a row that
was tagged in between. `StampStep` adds that statement.
`standalone_stamp_skips_grace` runs it: a tagged manifest carries a stamp
from an hour and a half ago; it is untagged; the removal keeps the older
stamp; and a run tombstones it at the very reading at which it was untagged,
with an hour of grace configured. The protocol restarts the clock at the
removal (`Hub.Oci.drop_restarts_grace`) and never has an unstamped unrooted
row to reconcile (`Hub.Oci.Inv.grace`).

## An applying run with no exit

`RigidStep` is the protocol without `giveUp`, with a finalize that demands
every action confirmed: the design in which an applying run leaves only
through complete success. `stuck` is a state the full protocol reaches by an
ordinary schedule: a late write replaced the object after the plan observed
it, so the action's conditional delete names an upload version that is no
longer there and can never succeed. `rigid_stuck` proves that under
`RigidStep` the run holds the registry lock in every state reachable from
there, and `rigid_blocks_writers` that every push, tag, and policy change is
refused forever. The full protocol leaves the same state in two steps
(`stuck_can_complete`).

## Theorems

* `Star.lax`: a run of the protocol is a run of the protocol with an extra
  step.
* `stale_lock_deletes_tagged`: with an unbacked lock check, a tag names a
  digest that was deleted.
* `standalone_stamp_skips_grace`: with a standalone stamp, a manifest is
  tombstoned at the reading at which it was untagged.
* `stuck_reachable`: the stuck state is reachable in the full protocol.
* `Held.start`, `Held.fresh`, `Held.step`, `rigid_stuck`,
  `rigid_blocks_writers`: without an exit the lock is held forever and every
  writer is refused.
* `stuck_can_complete`: the full protocol finalizes the same run.
-/

namespace Hub.Oci

/-! ## Adding one step to the protocol -/

/-- The protocol with one extra kind of step. -/
def LaxStep (extra : State → State → Prop) (s t : State) : Prop :=
  Step s t ∨ extra s t

/-- A run of the protocol is a run of the protocol with an extra step. -/
theorem Star.lax (extra : State → State → Prop) {s t : State} (run : Star Step s t) :
    Star (LaxStep extra) s t := by
  induction run with
  | refl => exact .refl _
  | tail _ step ih => exact .tail ih (.inl step)

/-- The start of every example: digest 7 is pushed to placement 0 as a
ten-byte blob with no children, at reading 0. -/
def pushed : State :=
  (trace State.initial [.claim 7, .put 7 0, .catalog 7 [] [0] 10 0]).2

/-! ## A lock check that is not backed -/

/-- The extra step of a writer whose lock check read a stale snapshot: it
adds a root with no comparison of the lock at all. -/
def StaleWrite (s t : State) : Prop :=
  ∃ kind source d, t = apply s (.addRoot kind source d)

/-- The protocol plus the stale writer. -/
def StaleStep : State → State → Prop :=
  LaxStep StaleWrite

/-- A run plans and applies the collection of digest 7. -/
def tombstoned : State :=
  (trace pushed [.plan 1 2 [7] [(7, 0, 0)] false 100, .apply 1 5]).2

/-- The stale writer tags digest 7 while the run holds the lock; then the
run deletes and finalizes. -/
def taggedThenDeleted : State :=
  (trace (apply tombstoned (.addRoot .tag 1 7))
    [.dispatch 1 0, .providerDelete 0 7 0, .confirm 1 0, .finalize 1]).2

/-- With a lock check that is not backed, the registry reaches a state in
which a tag names digest 7, and digest 7 has no catalog row and no object:
the run deleted it after the tag was written. -/
theorem stale_lock_deletes_tagged :
    Star StaleStep State.initial taggedThenDeleted ∧
      rooted taggedThenDeleted.roots 7 = true ∧ taggedThenDeleted.blobs 7 = none ∧
      taggedThenDeleted.store 0 7 = none := by
  refine ⟨?_, by decide, by decide, by decide⟩
  have first : Star StaleStep State.initial tombstoned :=
    Star.lax _ ((trace_reaches _ _).trans (trace_reaches _ _))
  have stale : StaleStep tombstoned (apply tombstoned (.addRoot .tag 1 7)) :=
    .inr ⟨.tag, 1, 7, rfl⟩
  exact (first.tail stale).trans (Star.lax _ (trace_reaches _ _))

/-! ## A grace stamp written on its own -/

/-- The extra step of a planner that stamps a row unreferenced in a statement
of its own, from a root set it read earlier. -/
def LateStamp (s t : State) : Prop :=
  ∃ d now, t = { s with blobs := fun d' => (s.blobs d').map (stampAt d now false d') }

/-- The protocol plus the standalone stamp. -/
def StampStep : State → State → Prop :=
  LaxStep LateStamp

/-- Digest 7 is pushed, the grace is set to an hour, and the manifest is
tagged. The planner had read the roots before the tag. -/
def taggedManifest : State :=
  (trace pushed [.setGrace 3600, .addRoot .tag 1 7]).2

/-- The planner's stamp lands at reading 100, on the tagged manifest. -/
def stampedWhileTagged : State :=
  { taggedManifest with
    blobs := fun d' => (taggedManifest.blobs d').map (stampAt 7 100 false d') }

/-- The tag is removed at reading 5000, and a run plans and applies at the
same reading. -/
def collectedAtOnce : State :=
  (trace stampedWhileTagged
    [.dropRoot .tag 1 7 5000, .plan 1 4 [7] [(7, 0, 0)] false 6000, .apply 1 5000]).2

/-- With a standalone stamp, a tagged manifest carries an unreferenced stamp,
and after it is untagged at reading 5000 a run tombstones it at reading 5000
although an hour of grace is configured. -/
theorem standalone_stamp_skips_grace :
    Star StampStep State.initial stampedWhileTagged ∧
      rooted stampedWhileTagged.roots 7 = true ∧
      (stampedWhileTagged.blobs 7).map (·.since) = some (some 100) ∧
      Star StampStep stampedWhileTagged collectedAtOnce ∧ collectedAtOnce.grace = 3600 ∧
      (collectedAtOnce.blobs 7).map (·.lifecycle) = some .tombstoned := by
  refine ⟨?_, by decide, by decide, Star.lax _ (trace_reaches _ _), by decide, by decide⟩
  have first : Star StampStep State.initial taggedManifest :=
    Star.lax _ ((trace_reaches _ _).trans (trace_reaches _ _))
  exact first.tail (.inr ⟨7, 100, rfl⟩)

/-! ## An applying run with no exit -/

/-- Which steps the rigid design has: no `giveUp`, and a finalize only when
every action is confirmed. -/
def rigidOk (s : State) : Event → Bool
  | .giveUp _ _ => false
  | .finalize r =>
    match s.runs r with
    | some run => run.actions.all fun a => a.phase == .confirmed
    | none => false
  | _ => true

/-- One step of the rigid design. -/
def RigidStep (s t : State) : Prop :=
  ∃ e, rigidOk s e = true ∧ Allowed s e ∧ t = apply s e

/-- Digest 7 is pushed and a run is planned against upload version 0. A late
write of the same bytes then replaces the object, which now has upload
version 1. The run is applied. Its one action names version 0. -/
def stuck : State :=
  (trace pushed [.plan 1 2 [7] [(7, 0, 0)] false 100, .latePut 7 0, .apply 1 5]).2

/-- The stuck state is reachable in the full protocol. -/
theorem stuck_reachable : Star Step State.initial stuck :=
  (trace_reaches _ _).trans (trace_reaches _ _)

/-- What stays true of the stuck state under the rigid design: run 1 holds
the lock, its one action is not confirmed, the object is there at a version
above 0, and every delete request for it names version 0. -/
structure Held (s : State) : Prop where
  /-- Run 1 holds the lock. -/
  lock : s.lock = some 1
  /-- Run 1 has one action, for digest 7 on placement 0 at version 0, not
  confirmed. -/
  action : ∃ run phase, s.runs 1 = some run ∧ run.actions = [⟨7, 0, 0, phase⟩] ∧
    phase ≠ .confirmed
  /-- The object is there, at a version above 0. -/
  object : ∃ w, s.store 0 7 = some w ∧ 0 < w
  /-- The provider has issued version 0. -/
  issued : 0 < s.nextVersion
  /-- Every delete request for the object names version 0. -/
  requests : ∀ i ∈ s.intents, i.placement = 0 → i.digest = 7 → i.version = 0
  /-- Digest 7 has a catalog row. -/
  row : (s.blobs 7).isSome = true

/-- The stuck state is held. -/
theorem Held.start : Held stuck := by
  refine ⟨by decide, ?_, ⟨1, by decide, by decide⟩, by decide, by decide, by decide⟩
  have actions : (stuck.runs 1).map (·.actions) = some [⟨7, 0, 0, .waiting⟩] := by decide
  cases found : stuck.runs 1 with
  | none =>
    rw [found] at actions
    cases actions
  | some run =>
    rw [found] at actions
    exact ⟨run, .waiting, rfl, by simpa using actions, by decide⟩

/-- A fresh write keeps the object there at a version above 0. -/
theorem Held.fresh {s : State} (h : Held s) (p d : Nat) :
    ∃ w, setObject s.store p d (some s.nextVersion) 0 7 = some w ∧ 0 < w := by
  obtain ⟨w, had, pos⟩ := h.object
  unfold setObject
  by_cases same : 0 = p ∧ 7 = d
  · exact ⟨s.nextVersion, by simp [same], h.issued⟩
  · exact ⟨w, by simp [same, had], pos⟩

/-- Every step of the rigid design keeps the stuck state held. -/
theorem Held.step {s t : State} (h : Held s) (step : RigidStep s t) : Held t := by
  obtain ⟨e, rigid, ok, rfl⟩ := step
  obtain ⟨run, phase, hr, only, open_⟩ := h.action
  have locked : s.unlocked = false := by simp [State.unlocked, h.lock]
  -- A step that leaves the lock, the runs, the objects, and the requests alone.
  have same : ∀ {t : State}, t.lock = s.lock → t.runs = s.runs → t.store = s.store →
      t.nextVersion = s.nextVersion → t.intents = s.intents →
      (t.blobs 7).isSome = true → Held t := by
    intro t lock runs store next intents row
    exact ⟨lock.trans h.lock, ⟨run, phase, by rw [runs]; exact hr, only, open_⟩,
      by rw [store]; exact h.object, by rw [next]; exact h.issued,
      by rw [intents]; exact h.requests, row⟩
  -- A row rewritten in place is still a row.
  have mapped : ∀ (f : Blob → Blob), ((s.blobs 7).map f).isSome = true := by
    intro f
    rw [Option.isSome_map]
    exact h.row
  -- A step that replaces a run by one with the same actions.
  have replaced : ∀ (r : Nat) (old new : Run), s.runs r = some old →
      new.actions = old.actions → Held { s with runs := s.runs.set r new } := by
    intro r old new ho acts
    refine ⟨h.lock, ?_, h.object, h.issued, h.requests, h.row⟩
    by_cases one : r = 1
    · subst one
      rw [hr] at ho
      cases ho
      exact ⟨new, phase, by simp [Map.set], acts.trans only, open_⟩
    · exact ⟨run, phase, by simpa [Map.set, Ne.symm one] using hr, only, open_⟩
  cases e with
  | claim d => simp [Allowed, guard, locked] at ok
  | put d p =>
    simp only [Allowed, guard, Option.isSome_iff_exists] at ok
    obtain ⟨wrote, hc⟩ := ok
    rw [apply_put hc]
    exact ⟨h.lock, ⟨run, phase, hr, only, open_⟩, h.fresh p d, Nat.succ_pos _, h.requests,
      h.row⟩
  | latePut d p =>
    exact ⟨h.lock, ⟨run, phase, hr, only, open_⟩, h.fresh p d, Nat.succ_pos _, h.requests,
      h.row⟩
  | catalog d children placed size now => simp [Allowed, guard, locked] at ok
  | releaseClaim d => exact same rfl rfl rfl rfl rfl h.row
  | addRoot kind source d => simp [Allowed, guard, locked] at ok
  | dropRoot kind source d now => exact same rfl rfl rfl rfl rfl (mapped _)
  | setGrace seconds => simp [Allowed, guard, locked] at ok
  | setRoute enabled => simp [Allowed, guard, locked] at ok
  | plan r captured candidates targets retire expires => simp [Allowed, guard, locked] at ok
  | planBlocked r =>
    simp only [Allowed, guard, Option.isNone_iff_eq_none] at ok
    refine ⟨h.lock, ⟨run, phase, ?_, only, open_⟩, h.object, h.issued, h.requests, h.row⟩
    have ne : (1 : Nat) ≠ r := fun eq => by
      rw [← eq, hr] at ok
      cases ok
    simpa [apply, Map.set, ne] using hr
  | apply r now => simp [Allowed, guard, locked] at ok
  | abort r =>
    simp only [apply]
    split
    · next old ho => exact replaced r old _ ho rfl
    · exact same rfl rfl rfl rfl rfl h.row
  | expire r now =>
    simp only [apply]
    split
    · next old ho => exact replaced r old _ ho rfl
    · exact same rfl rfl rfl rfl rfl h.row
  | dispatch r i =>
    obtain ⟨lock, run', a, _, ha, _⟩ := guard_dispatch ok
    obtain ⟨hr', hi⟩ := State.action_eq.mp ha
    have one : r = 1 := Option.some.inj (lock.symm.trans h.lock)
    subst one
    rw [hr] at hr'
    cases hr'
    rw [only] at hi
    have first : i = 0 := by
      cases i with
      | zero => rfl
      | succ j => simp at hi
    subst first
    have isA : a = ⟨7, 0, 0, phase⟩ := by simpa using hi.symm
    subst isA
    rw [apply_dispatch ha]
    refine ⟨h.lock, ⟨run.setPhase 0 ⟨7, 0, 0, phase⟩ .sent, .sent, by simp [Map.set],
      by simp [Run.setPhase, only], by decide⟩, h.object, h.issued, ?_, mapped _⟩
    intro j hj hp hd
    rcases List.mem_cons.mp hj with rfl | old
    · rfl
    · exact h.requests j old hp hd
  | providerDelete p d v =>
    have recorded : (⟨p, d, v⟩ : Intent) ∈ s.intents := by simpa [Allowed, guard] using ok
    obtain ⟨w, had, pos⟩ := h.object
    refine ⟨h.lock, ⟨run, phase, hr, only, open_⟩, ⟨w, ?_, pos⟩, h.issued, h.requests, h.row⟩
    refine delete_keeps had ?_ recorded
    intro i hi hp hd
    rw [h.requests i hi hp hd]
    exact pos
  | confirm r i =>
    simp only [Allowed, guard, Bool.and_eq_true, beq_iff_eq] at ok
    obtain ⟨lock, rest⟩ := ok
    have one : r = 1 := Option.some.inj (lock.symm.trans h.lock)
    subst one
    cases ha : s.action 1 i with
    | none => simp [ha] at rest
    | some pair =>
      obtain ⟨run', a⟩ := pair
      obtain ⟨hr', hi⟩ := State.action_eq.mp ha
      rw [hr] at hr'
      cases hr'
      rw [only] at hi
      have first : i = 0 := by
        cases i with
        | zero => rfl
        | succ j => simp at hi
      subst first
      have isA : a = ⟨7, 0, 0, phase⟩ := by simpa using hi.symm
      subst isA
      obtain ⟨w, had, _⟩ := h.object
      simp [ha, had] at rest
  | giveUp r i => simp [rigidOk] at rigid
  | finalize r =>
    simp only [Allowed, guard, Bool.and_eq_true, beq_iff_eq] at ok
    have one : r = 1 := Option.some.inj (ok.1.symm.trans h.lock)
    subst one
    simp only [rigidOk, hr, only, List.all_cons, List.all_nil, Bool.and_true, beq_iff_eq] at rigid
    exact absurd rigid open_
  | repair p d v =>
    simp only [Allowed, guard, Bool.and_eq_true, Option.isNone_iff_eq_none] at ok
    refine ⟨h.lock, ⟨run, phase, hr, only, open_⟩, h.object, h.issued, ?_, h.row⟩
    intro i hi hp hd
    rcases List.mem_cons.mp hi with rfl | old
    · have none := ok.1.1
      have isSeven : d = 7 := hd
      rw [isSeven] at none
      have some := h.row
      rw [none] at some
      cases some
    · exact h.requests i old hp hd
  | fenceTake op => simp [Allowed, guard, locked] at ok
  | fenceRelease op => exact same rfl rfl rfl rfl rfl h.row

/-- **Without an exit, the lock is held forever.** In the design where an
applying run leaves only by confirming every action, the run holds the
registry lock in every state reachable from the stuck state. -/
theorem rigid_stuck {t : State} (run : Star RigidStep stuck t) : t.lock = some 1 :=
  (Star.invariant (inv := Held) (fun _ _ h step => h.step step) run Held.start).lock

/-- And so every push, tag, and policy change to the registry is refused
forever. -/
theorem rigid_blocks_writers {t : State} (run : Star RigidStep stuck t) {e : Event}
    (isWriter : e.writer = true) : ¬ Allowed t e := by
  intro ok
  have free := (writer_checks_and_bumps isWriter ok).1
  rw [rigid_stuck run] at free
  cases free

/-- The full protocol finalizes the same run: the action is recorded dead,
the row is restored because no delete request was ever recorded for it, and
the lock is released. -/
theorem stuck_can_complete :
    CanReach Step
      (fun t => t.lock = none ∧ t.fence = stuck.fence ∧
        ∃ after, t.runs 1 = some after ∧ after.phase = .complete) stuck :=
  applying_can_complete (by decide) (by decide)

end Hub.Oci
