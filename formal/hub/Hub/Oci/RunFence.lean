import Hub.Oci.RunExitPurge

/-!
# A deletion never strands a session or a run

Joining the deletion operation to the other mechanisms exposed a gap: the
registry's `fenceTake` compares only the collection lock, so a deletion
could take the fence, list every placement empty, and commit while an upload
session was still open. A committed operation observes nothing but late
provider deletes, so that session could never close its root or release its
claim, and its exit would be false.

The composite closes the gap at the operation's own guard
(`Hub.Oci.Registry.settled`): the fence is taken only when every session has
ended and holds no claim. This module proves that is enough for sessions
and the lock; `Hub.Oci.RunQuiet` does the same for collection runs, repair
plans, and jobs, with the second condition `Hub.Oci.Registry.quiesced`. While the
operation is `fenced` or `committed` (`Shut`):

* **every session has ended and holds no claim**: none is open when the
  fence is taken; opening one is a catalog-affecting write, which the fence
  refuses and a committed operation does not observe; and a session that has
  ended never changes phase or takes a claim again;
* **the collection lock is free**: the fence and the lock exclude each other
  (`Hub.Oci.Excl`), the commit only releases the fence, and after it the
  registry changes by provider deletes alone.

So the exits of sessions, claims, applying runs, and action jobs need no
hypothesis about the deletion operation: their own hypothesis (a session
that has not ended, a held lock) contradicts `Shut`.

## What backs the guard

"Every session has ended" is read by the statement that sets the fence, on
the registry state row every session-opening statement updates, so no
session can be opened between the read and the write.

## Theorems

* `Refine.Purge.shut_step`, `Refine.Purge.shut_reach`: while shut, the lock
  is free, on the deletion operation joined to the registry.
* `Refine.Purge.foreign_phase`, `Refine.Purge.follows_phase`,
  `Refine.Purge.acts_shut`: observing keeps the phase, and an operation
  becomes shut only by taking the fence.
* `Refine.Upload.closed_step`: a session that has ended and holds no claim
  stays so.
* `closed_iff`, `turn_closed`, `turn_unowned`, `turn_acts`, `exec_shut`: the same for the
  composite's transactions.
* `Reached.shut`: the invariant, in every reachable world.
* `Reached.shut_lock`, `Reached.shut_sessions`, `Reached.live_not_committed`,
  `Reached.locked_not_committed`: its uses.
-/

namespace Hub.Oci.Refine.Purge

open Hub.Oci

variable {s : State}

/-- The operation holds the fence or has committed. -/
def Shut (s : State) : Prop :=
  s.loc.phase = .fenced ∨ s.loc.phase = .committed

/-- **While shut, the lock stays free**, across one step of the operation
joined to the registry. -/
theorem shut_step (agree : Agree s) (excl : Excl s.wire.reg)
    (free : Shut s → s.wire.reg.lock = none) {t : State} (step : Step s t) (shut : Shut t) :
    t.wire.reg.lock = none := by
  have agree' := agree.step step
  have excl' : Excl t.wire.reg := Excl.reach (Wire.reaches (refines step)) excl
  rcases shut with fenced | committed
  · have fence := (registry_fence agree').mpr fenced
    rcases excl' with lock | unfenced
    · exact lock
    · rw [fence] at unfenced
      cases unfenced
  · obtain ⟨e, ok, rfl⟩ := step
    cases e with
    | own o =>
      cases o with
      | commit =>
        have guarded : Oci.Purge.guard s.loc .commit = true := ok.1
        simp only [Oci.Purge.guard, Bool.and_eq_true, beq_iff_eq] at guarded
        obtain ⟨_, after⟩ := own_wire_one (e := .commit) rfl ok
        rw [after]
        exact (lock_same (s := s.wire.reg) (e := .fenceRelease op) (by intro r now h; cases h)
          (by intro r h; cases h)).trans (free (.inl guarded.1.1.1))
      | inventory p =>
        have guarded : Oci.Purge.guard s.loc (.inventory p) = true := ok.1
        simp only [Oci.Purge.guard, Bool.and_eq_true, beq_iff_eq] at guarded
        have same : s.loc.phase = .committed := committed
        rw [guarded.1.1] at same
        cases same
      | fence => cases committed
      | fail => cases committed
      | cancel => cases committed
      | retry => cases committed
    | wire x =>
      have was : s.loc.phase = .committed := by
        rw [← Frame.Purge.follow_phase s x]
        exact committed
      have out : foreign s x = true := ok.2
      cases x with
      | gc g =>
        cases g <;> simp [foreign, was] at out
        exact (lock_same (by intro r now h; cases h) (by intro r h; cases h)).trans
          (free (.inr was))
      | send d p => simp [foreign, was] at out
      | land => simp [foreign, was] at out
      | lapse => simp [foreign, was] at out

/-- **While shut, the lock is free**, in every state the operation reaches
from one where that holds. -/
theorem shut_reach (agree : Agree s) (excl : Excl s.wire.reg)
    (free : Shut s → s.wire.reg.lock = none) {t : State} (run : Star Step s t) (shut : Shut t) :
    t.wire.reg.lock = none :=
  (Star.invariant
    (inv := fun u => Agree u ∧ Excl u.wire.reg ∧ (Shut u → u.wire.reg.lock = none))
    (fun _ _ h st =>
      ⟨h.1.step st, Excl.reach (Wire.reaches (refines st)) h.2.1, shut_step h.1 h.2.1 h.2.2 st⟩)
    run ⟨agree, excl, free⟩).2.2 shut

/-- Which statements the operation observes depends only on its phase. -/
theorem foreign_phase {a b : State} (same : b.loc.phase = a.loc.phase) (x : Wire.Event) :
    foreign b x = foreign a x := by
  cases x with
  | gc g => cases g <;> simp [foreign, same]
  | send d p => simp [foreign, same]
  | land => simp [foreign, same]
  | lapse => simp [foreign, same]

/-- Observing statements keeps the operation's phase, and every observed
statement was outside its footprint. -/
theorem follows_phase : ∀ (xs : List Wire.Event) (a b : State), machine.follows xs a b →
    b.loc.phase = a.loc.phase ∧ ∀ x ∈ xs, foreign a x = true
  | [], a, b, done => by
    cases done
    exact ⟨rfl, fun _ h => by cases h⟩
  | x :: rest, a, b, ⟨k, first, more⟩ => by
    obtain ⟨ok, rfl⟩ := first
    obtain ⟨phase, out⟩ := follows_phase rest _ b more
    have one : (apply a (.wire x)).loc.phase = a.loc.phase := Frame.Purge.follow_phase a x
    refine ⟨phase.trans one, fun y hy => ?_⟩
    rcases List.mem_cons.mp hy with rfl | later
    · exact ok.2
    · rw [← foreign_phase one y]
      exact out y later

/-- **An operation becomes shut only by taking the fence.** If it is shut
after a transaction and was not before, the transaction carries its
`fenceTake`. -/
theorem acts_shut {xs : List Wire.Event} {a b : State} (acts : machine.Acts xs a b)
    (shut : Shut b) : Shut a ∨ Wire.Event.gc (.fenceTake op) ∈ xs := by
  rcases acts with followed | ⟨before, mine, after, a', b', rfl, first, ⟨e, rfl, ok, rfl⟩, last⟩
  · have phase := (follows_phase xs a b followed).1
    unfold Shut at shut ⊢
    rw [phase] at shut
    exact .inl shut
  · have p1 := (follows_phase before a a' first).1
    have p2 := (follows_phase after _ b last).1
    have shut' : Shut (apply a' (.own e)) := by
      unfold Shut at shut ⊢
      rw [p2] at shut
      exact shut
    have back : Shut a' → Shut a := by
      intro h
      unfold Shut at h ⊢
      rw [p1] at h
      exact h
    cases e with
    | fence => exact .inr (by simp [emit])
    | commit =>
      have guarded : Oci.Purge.guard a'.loc .commit = true := ok.1
      simp only [Oci.Purge.guard, Bool.and_eq_true, beq_iff_eq] at guarded
      exact .inl (back (.inl guarded.1.1.1))
    | inventory p =>
      have guarded : Oci.Purge.guard a'.loc (.inventory p) = true := ok.1
      simp only [Oci.Purge.guard, Bool.and_eq_true, beq_iff_eq] at guarded
      exact .inl (back (.inl guarded.1.1))
    | fail => rcases shut' with h | h <;> cases h
    | cancel => rcases shut' with h | h <;> cases h
    | retry => rcases shut' with h | h <;> cases h

end Hub.Oci.Refine.Purge

namespace Hub.Oci.Refine.Upload

open Hub.Oci

/-- **A session that has ended and holds no claim stays so**: no step of
its own or of any other party reopens it or gives it a claim. -/
theorem closed_step {tm : Oci.Upload.Timing} {s t : State} (step : Step tm s t)
    (done : s.up.phase.terminal = true) (unowned : s.owns = false) :
    t.up.phase.terminal = true ∧ t.owns = false := by
  obtain ⟨ev, h⟩ := step
  cases ev with
  | wire x =>
    simp only [next] at h
    split at h
    · cases h
      exact ⟨done, unowned⟩
    · cases h
  | send =>
    simp only [next] at h
    split at h
    · cases h
      exact ⟨done, unowned⟩
    · cases h
  | step e now =>
    simp only [next] at h
    split at h
    case isFalse => cases h
    next ok =>
    simp only [Bool.and_eq_true] at ok
    obtain ⟨w, _, rfl⟩ := Option.map_eq_some_iff.mp h
    have final := (Oci.Upload.terminal_final (tm := tm) ⟨e, ok.1, rfl⟩ done).1
    refine ⟨by rw [show (Oci.Upload.apply tm s.up e).phase = s.up.phase from final]; exact done,
      ?_⟩
    cases e with
    | claim at_ work =>
      -- A claim leaves the session `completing`, which is not terminal.
      rw [← final] at done
      cases done
    | finish claim at_ deduplicated => rfl
    | cancel => rfl
    | fail at_ => rfl
    | _ => exact unowned

end Hub.Oci.Refine.Upload

namespace Hub.Oci.Registry

open Hub.Oci

variable {tm : Timing} {w w' : World}

/-- `closed`, as the two facts it tests. -/
theorem closed_iff {c : State} :
    c.sessions.all closed = true ↔
      ∀ a ∈ c.sessions, a.up.phase.terminal = true ∧ a.owns = false := by
  simp [List.all_eq_true, closed]

/-- A transaction leaves ended, claimless sessions ended and claimless. -/
theorem turn_closed {c c' : State} {xs : List Wire.Event} {cast : Cast tm} (good : Good c)
    (done : turn tm c xs cast = some c') (ended : c.sessions.all closed = true) :
    c'.sessions.all closed = true := by
  obtain ⟨_, _, sessions, _⟩ := turn_step done
  refine closed_iff.mpr fun b hb => ?_
  exact Machine.All.invariant (Refine.Upload.machine tm.upload)
    (good := fun a => a.up.phase.terminal = true ∧ a.owns = false)
    (fun _ _ _ g st => Refine.Upload.closed_step st g.1 g.2) _ _ sessions
    (fun a ha => ⟨by
      show Oci.Inv a.wire.reg
      rw [(good.sessions a ha).1]
      exact good.inv, closed_iff.mp ended a ha⟩) b hb

/-- What a transaction the deletion operation only observes does: its
statements commit, the operation keeps its phase, and each statement was
outside the operation's footprint. -/
theorem turn_unowned {c c' : State} {xs : List Wire.Event} {cast : Cast tm}
    (done : turn tm c xs cast = some c') (none_ : cast.purge = none) :
    (∃ wire, Wire.run c.wire xs = some wire) ∧ c'.purge.loc.phase = c.purge.loc.phase ∧
      ∀ x ∈ xs, Refine.Purge.foreign c.purge x = true := by
  simp only [turn] at done
  split at done
  · next wire _ _ _ _ _ _ _ hw _ _ _ hp _ _ _ =>
    cases done
    rw [none_] at hp
    obtain ⟨phase, out⟩ := Refine.Purge.follows_phase xs _ _ (Watcher.all_sound _ xs _ _ hp)
    exact ⟨⟨wire, hw⟩, phase, out⟩
  · cases done

/-- The deletion operation's part in a transaction, with the transaction's
own statements. -/
theorem turn_acts {c c' : State} {xs : List Wire.Event} {cast : Cast tm}
    (done : turn tm c xs cast = some c') : Refine.Purge.machine.Acts xs c.purge c'.purge := by
  simp only [turn] at done
  split at done
  · next _ _ _ _ _ _ _ _ _ _ _ _ hp _ _ _ =>
    cases done
    exact Watcher.part_sound _ hp
  · cases done

/-- **Every transaction keeps the sessions ended while the operation is
shut.** -/
theorem exec_shut {l : Label} (good : Good w.core) (done : exec tm w l = some w')
    (ih : Refine.Purge.Shut w.core.purge → w.core.sessions.all closed = true)
    (shut : Refine.Purge.Shut w'.core.purge) : w'.core.sessions.all closed = true := by
  have viaTurn : ∀ {xs : List Wire.Event} {cast : Cast tm}, cast.purge = none →
      (turn tm w.core xs cast).map (fun c => ({ w with core := c } : World)) = some w' →
      w'.core.sessions.all closed = true := by
    intro xs cast none_ h
    obtain ⟨c, ran, rfl⟩ := Option.map_eq_some_iff.mp h
    have phase := (turn_unowned ran none_).2.1
    refine turn_closed good ran (ih ?_)
    unfold Refine.Purge.Shut at shut ⊢
    rw [← phase]
    exact shut
  cases l with
  | open_ id digest placement children expires =>
    simp only [exec] at done
    split at done
    case isFalse => cases done
    obtain ⟨c, ran, rfl⟩ := Option.map_eq_some_iff.mp done
    obtain ⟨⟨wire, hw⟩, phase, out⟩ := turn_unowned ran rfl
    have was : Refine.Purge.Shut w.core.purge := by
      unfold Refine.Purge.Shut at shut ⊢
      rw [← phase]
      exact shut
    have foreign := out _ List.mem_cons_self
    rcases was with fenced | committed
    · have allowed : Oci.Allowed w.core.purge.wire.reg (.addRoot .upload id digest) := by
        rw [good.purge.1]
        simp only [Wire.run] at hw
        split at hw
        · next ok =>
          simp only [Wire.guard, Bool.and_eq_true] at ok
          exact ok.1
        · cases hw
      exact absurd allowed (Refine.Purge.fenced_blocks_writers good.purge.2 fenced rfl)
    · simp [Refine.Purge.foreign, committed] at foreign
  | session k e now =>
    simp only [exec] at done
    split at done
    · exact viaTurn rfl done
    · cases done
  | send k =>
    simp only [exec] at done
    split at done
    · exact viaTurn rfl done
    · cases done
  | tag e now => exact viaTurn rfl done
  | purge e =>
    simp only [exec] at done
    split at done
    case isFalse => cases done
    next quiet =>
    obtain ⟨c, ran, rfl⟩ := Option.map_eq_some_iff.mp done
    rcases Refine.Purge.acts_shut (turn_acts ran) shut with was | taken
    · exact turn_closed good ran (ih was)
    · cases e <;> simp [Refine.Purge.emit] at taken
      exact turn_closed good ran (Bool.and_eq_true_iff.mp quiet).1
  | build k e =>
    simp only [exec] at done
    split at done
    · exact viaTurn rfl done
    · cases done
  | planRepair expires actions =>
    simp only [exec] at done
    split at done
    · cases done
      exact ih shut
    · cases done
  | repair k e =>
    simp only [exec] at done
    split at done
    · exact viaTurn rfl done
    · cases done
  | enqueue r i payload =>
    simp only [exec] at done
    split at done
    · cases done
      exact ih shut
    · cases done
  | job k wk =>
    simp only [exec] at done
    split at done
    · exact viaTurn rfl done
    · cases done
  | finalize r => exact viaTurn rfl done
  | registry x =>
    obtain ⟨c, ran, rfl⟩ := Option.map_eq_some_iff.mp done
    have phase := (turn_unowned ran rfl).2.1
    refine turn_closed good ran (ih ?_)
    unfold Refine.Purge.Shut at shut ⊢
    rw [← phase]
    exact shut

variable {placements : List Nat} {limit : Nat}

/-- **While the deletion operation holds the fence or has committed, every
session has ended and holds no claim, and the collection lock is free**, in
every state reachable from the empty registry. -/
theorem Reached.shut (reached : Reached tm placements limit w) :
    Refine.Purge.Shut w.core.purge →
      w.core.sessions.all closed = true ∧ w.core.wire.reg.lock = none := by
  induction reached with
  | refl =>
    intro shut
    rcases shut with h | h <;> cases h
  | tail prev step ih =>
    intro shut
    have good := Reached.good prev
    obtain ⟨l, done⟩ := step
    refine ⟨exec_shut good done (fun s => (ih s).1) shut, ?_⟩
    have excl : Excl _ := Excl.reach (Reached.registry_run prev) Excl.initial
    have lock := Refine.Purge.shut_reach good.purge.2 (by rw [good.purge.1]; exact excl)
      (fun s => by rw [good.purge.1]; exact (ih s).2) (exec_purge done) shut
    rw [(exec_good good done).purge.1] at lock
    exact lock

/-- While shut, the lock is free. -/
theorem Reached.shut_lock (reached : Reached tm placements limit w)
    (shut : Refine.Purge.Shut w.core.purge) : w.core.wire.reg.lock = none :=
  (reached.shut shut).2

/-- While shut, every session has ended and holds no claim. -/
theorem Reached.shut_sessions (reached : Reached tm placements limit w)
    (shut : Refine.Purge.Shut w.core.purge) {k : Nat} {a : Refine.Upload.State}
    (hk : w.core.sessions[k]? = some a) : a.up.phase.terminal = true ∧ a.owns = false :=
  closed_iff.mp (reached.shut shut).1 a (List.mem_of_getElem? hk)

/-- A world with a session that has not ended, or that holds a claim, is
not a deleted registry. -/
theorem Reached.live_not_committed (reached : Reached tm placements limit w) {k : Nat}
    {a : Refine.Upload.State} (hk : w.core.sessions[k]? = some a)
    (live : a.up.phase.terminal = false ∨ a.owns = true) :
    w.core.purge.loc.phase ≠ .committed := by
  intro committed
  obtain ⟨done, unowned⟩ := reached.shut_sessions (.inr committed) hk
  rcases live with h | h
  · rw [done] at h
    cases h
  · rw [unowned] at h
    cases h

/-- A world whose collection lock is held is not a deleted registry. -/
theorem Reached.locked_not_committed (reached : Reached tm placements limit w) {r : Nat}
    (held : w.core.wire.reg.lock = some r) : w.core.purge.loc.phase ≠ .committed := by
  intro committed
  have free := reached.shut_lock (.inr committed)
  rw [free] at held
  cases held

end Hub.Oci.Registry
