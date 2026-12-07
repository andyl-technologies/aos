import Hub.Oci.RunExitSession
import Hub.Oci.RunExitPurge
import Hub.Oci.RunFence
import Hub.Oci.RunQuiesce

/-!
# Deleting an empty registry, from every reachable state

`Hub.Oci.Registry.Reached.empty_can_delete` deletes a registry that is
retired, unlocked, and holds no object, provided every upload session has
already ended, no collection run is still planned, and every repair plan
has ended: the fence is taken only on a quiet registry. This module removes
those provisos. From every state reachable from the empty registry, the
composite can first end every session that is still open, then end every
repair plan and cancel every planned run (`Hub.Oci.RunQuiesce`), and then
delete the registry, as one path.

## How the sessions are ended

A session that has not ended is failed (`fail_accepted`): one transaction of
the session and the ledger, carrying the release of the session's claim, if
it owns one, and the removal of its root. `fail_frame` says what that
transaction leaves alone, which is everything the deletion asks about:

* the deletion operation's own rows (it only observes two statements that
  are neither writes nor deletes of objects);
* the collection lock and every stored object (the two statements touch
  claims and roots only);
* every other session's being closed (`Refine.Upload.closed_step`).

`opens` counts the sessions that are not closed. The transaction lowers it
(`opens_lt`), so repeating it ends every session.

A session is *closed* when it has ended and owns no claim. `Tidy` is the
invariant that a session that has ended owns no claim: only `finish`,
`cancel`, and `fail` end a session, and each gives the claim up in the same
transaction. So a session that is not closed has not ended, and can be
failed.

## Theorems

* `Refine.Upload.tidy_step`, `turn_tidy`, `exec_tidy`, `Reached.tidy`: a
  session that has ended owns no claim, in every reachable state.
* `acts_closed`, `opens_le`, `opens_lt`, `opens_zero`, `open_session`: the
  count of sessions that are not closed.
* `closing_frame`, `closing_calm`: the closing statements change neither the
  lock nor any stored object, and are calm.
* `Refine.Purge.follows_calm`: observing statements that are neither object
  writes nor deletes leaves the deletion operation's rows as they were.
* `turn_frame`: the registry, the sessions, and the deletion operation after
  a transaction.
* `fail_frame`: failing a session keeps everything the deletion asks about
  and closes one more session.
* `Reached.sessions_can_all_close`: every session can be closed, with the
  deletion operation, the lock, and the stored objects as they were.
* `canReach_of_star`: a path followed by a possible exit is a possible exit.
* `Reached.empty_registry_can_delete`: an empty, retired, unlocked registry
  can be deleted from every reachable state.
-/

namespace Hub.Oci.Refine.Upload

open Hub.Oci

/-- **Only the steps that give the claim up end a session**: if a session
that has ended owns no claim before a step, the same holds after it. -/
theorem tidy_step {tm : Oci.Upload.Timing} {s t : State} (step : Step tm s t)
    (tidy : s.up.phase.terminal = true → s.owns = false) :
    t.up.phase.terminal = true → t.owns = false := by
  intro ended
  cases was : s.up.phase.terminal with
  | true => exact (closed_step step was (tidy was)).2
  | false =>
    obtain ⟨ev, h⟩ := step
    cases ev with
    | wire x =>
      simp only [next] at h
      split at h
      · cases h
        rw [was] at ended
        cases ended
      · cases h
    | send =>
      simp only [next] at h
      split at h
      · cases h
        rw [was] at ended
        cases ended
      · cases h
    | step e now =>
      simp only [next] at h
      split at h
      case isFalse => cases h
      next ok =>
      simp only [Bool.and_eq_true] at ok
      obtain ⟨w, _, rfl⟩ := Option.map_eq_some_iff.mp h
      have ended' : (Oci.Upload.apply tm s.up e).phase.terminal = true := ended
      -- A step that keeps the phase cannot have ended the session.
      have kept : (Oci.Upload.apply tm s.up e).phase = s.up.phase → False := by
        intro same
        rw [same, was] at ended'
        cases ended'
      cases e with
      | finish claim at_ deduplicated => rfl
      | cancel => rfl
      | fail at_ => rfl
      | claim at_ work => cases ended'
      | takeover at_ work =>
        exfalso
        simp only [Oci.Upload.apply] at ended'
        first
          | cases ended'
          | (split at ended' <;> first | cases ended' | (rw [was] at ended'; cases ended'))
          | (rw [was] at ended'; cases ended')
      | timeout k =>
        exfalso
        refine kept ?_
        simp only [Oci.Upload.apply]
        first | rfl | (split <;> rfl)
      | append k offset size =>
        exfalso
        refine kept ?_
        simp only [Oci.Upload.apply]
        first | rfl | (split <;> rfl)
      | _ => exact (kept rfl).elim

end Hub.Oci.Refine.Upload

namespace Hub.Oci.Refine.Purge

open Hub.Oci

/-- A statement that neither writes nor deletes an object, and is not a
finalize: the release of a claim or the removal of a root. -/
def Calm (x : Wire.Event) : Prop :=
  (∃ d, x = .gc (.releaseClaim d)) ∨ ∃ kind source d now, x = .gc (.dropRoot kind source d now)

/-- **Observing calm statements leaves the deletion operation's rows as they
were.** -/
theorem follows_calm : ∀ (xs : List Wire.Event) (a b : State), machine.follows xs a b →
    (∀ x ∈ xs, Calm x) → b.loc = a.loc
  | [], a, b, done, _ => by
    cases done
    rfl
  | x :: rest, a, b, ⟨k, first, more⟩, calm => by
    have later := follows_calm rest k b more fun y hy => calm y (List.mem_cons_of_mem _ hy)
    obtain ⟨_, rfl⟩ := first
    have one : (apply a (.wire x)).loc = a.loc := by
      rcases calm x List.mem_cons_self with ⟨d, rfl⟩ | ⟨kind, source, d, now, rfl⟩ <;> rfl
    exact later.trans one

end Hub.Oci.Refine.Purge

namespace Hub.Oci.Registry

open Hub.Oci

variable {tm : Timing} {w w' : World}

/-! ## A session that has ended owns no claim -/

/-- A session that has ended owns no claim. -/
def Tidy (c : State) : Prop :=
  ∀ a ∈ c.sessions, a.up.phase.terminal = true → a.owns = false

/-- A transaction keeps `Tidy`. -/
theorem turn_tidy {c c' : State} {xs : List Wire.Event} {cast : Cast tm} (good : Good c)
    (done : turn tm c xs cast = some c') (tidy : Tidy c) : Tidy c' := by
  obtain ⟨_, _, sessions, _⟩ := turn_step done
  intro b hb
  exact Machine.All.invariant (Refine.Upload.machine tm.upload)
    (good := fun a => a.up.phase.terminal = true → a.owns = false)
    (fun _ _ _ g st => Refine.Upload.tidy_step st g) _ _ sessions
    (fun a ha => ⟨by
      show Oci.Inv a.wire.reg
      rw [(good.sessions a ha).1]
      exact good.inv, tidy a ha⟩) b hb

/-- Every label keeps `Tidy`. -/
theorem exec_tidy {l : Label} (good : Good w.core) (done : exec tm w l = some w')
    (tidy : Tidy w.core) : Tidy w'.core := by
  have viaTurn : ∀ {xs : List Wire.Event} {cast : Cast tm},
      (turn tm w.core xs cast).map (fun c => ({ w with core := c } : World)) = some w' →
      Tidy w'.core := by
    intro xs cast h
    obtain ⟨c, ran, rfl⟩ := Option.map_eq_some_iff.mp h
    exact turn_tidy good ran tidy
  cases l with
  | open_ id digest placement children expires =>
    simp only [exec] at done
    split at done
    case isFalse => cases done
    obtain ⟨c, ran, rfl⟩ := Option.map_eq_some_iff.mp done
    intro b hb
    rcases List.mem_append.mp hb with old | new
    · exact turn_tidy good ran tidy b old
    · cases List.mem_singleton.mp new
      intro _
      rfl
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
    · cases done
      exact tidy
    · cases done
  | repair k e =>
    simp only [exec] at done
    split at done
    · exact viaTurn done
    · cases done
  | enqueue r i payload =>
    simp only [exec] at done
    split at done
    · cases done
      exact tidy
    · cases done
  | job k wk =>
    simp only [exec] at done
    split at done
    · exact viaTurn done
    · cases done
  | finalize r => exact viaTurn done
  | registry x =>
    obtain ⟨c, ran, rfl⟩ := Option.map_eq_some_iff.mp done
    exact turn_tidy good ran tidy

variable {placements : List Nat} {limit : Nat}

/-- **A session that has ended owns no claim**, in every state reachable
from the empty registry. -/
theorem Reached.tidy (reached : Reached tm placements limit w) : Tidy w.core := by
  induction reached with
  | refl =>
    intro a ha
    cases ha
  | tail prev step ih =>
    obtain ⟨l, done⟩ := step
    exact exec_tidy (Reached.good prev) done ih

/-! ## Counting the sessions that are not closed -/

/-- The number of sessions that are not closed. -/
def opens : List Refine.Upload.State → Nat
  | [] => 0
  | a :: rest => (if closed a then 0 else 1) + opens rest

/-- A closed session stays closed through any part it takes in a
transaction. -/
theorem acts_closed {tu : Oci.Upload.Timing} {xs : List Wire.Event} {a b : Refine.Upload.State}
    (acts : (Refine.Upload.machine tu).Acts xs a b) (was : closed a = true) :
    closed b = true := by
  have keep : ∀ u v : Refine.Upload.State, closed u = true → Refine.Upload.Step tu u v →
      closed v = true := by
    intro u v cu st
    simp only [closed, Bool.and_eq_true, Bool.not_eq_true'] at cu ⊢
    exact Refine.Upload.closed_step st cu.1 cu.2
  exact Star.invariant keep (Machine.Acts.star _ acts) was

/-- A transaction never raises the count. -/
theorem opens_le {tu : Oci.Upload.Timing} {xs : List Wire.Event} :
    ∀ (as bs : List Refine.Upload.State), (Refine.Upload.machine tu).All xs as bs →
      opens bs ≤ opens as
  | [], _, all => by
    cases all
    exact Nat.le_refl _
  | a :: rest, _, ⟨b, more, rfl, acts, others⟩ => by
    have ih := opens_le rest more others
    simp only [opens]
    cases ca : closed a with
    | true =>
      rw [acts_closed acts ca]
      simpa using ih
    | false =>
      cases closed b <;> simp <;> omega

/-- A transaction that closes one session lowers the count. -/
theorem opens_lt {tu : Oci.Upload.Timing} {xs : List Wire.Event} :
    ∀ (k : Nat) (as bs : List Refine.Upload.State), (Refine.Upload.machine tu).All xs as bs →
      ∀ a b, as[k]? = some a → bs[k]? = some b → closed a = false → closed b = true →
        opens bs < opens as
  | _, [], _, _, a, _, ha, _, _, _ => by cases ha
  | 0, a' :: rest, _, ⟨b', more, rfl, _, others⟩, a, b, ha, hb, ca, cb => by
    cases ha
    cases hb
    have := opens_le rest more others
    simp only [opens, ca, cb]
    simp
    omega
  | k + 1, a' :: rest, _, ⟨b', more, rfl, acts, others⟩, a, b, ha, hb, ca, cb => by
    have ih := opens_lt k rest more others a b
      (by simpa using ha) (by simpa using hb) ca cb
    simp only [opens]
    cases ca' : closed a' with
    | true =>
      rw [acts_closed acts ca']
      simpa using ih
    | false =>
      cases closed b' <;> simp <;> omega

/-- With no session counted, every session is closed. -/
theorem opens_zero : ∀ as : List Refine.Upload.State, opens as = 0 → as.all closed = true
  | [], _ => rfl
  | a :: rest, zero => by
    simp only [opens] at zero
    cases ca : closed a with
    | true =>
      rw [ca] at zero
      simp only [List.all_cons, ca, Bool.true_and]
      exact opens_zero rest (by simpa using zero)
    | false =>
      rw [ca] at zero
      simp at zero

/-- With a session counted, some session is not closed. -/
theorem open_session : ∀ as : List Refine.Upload.State, opens as ≠ 0 →
    ∃ (k : Nat) (a : Refine.Upload.State), as[k]? = some a ∧ closed a = false
  | [], some_ => absurd rfl some_
  | a :: rest, some_ => by
    cases ca : closed a with
    | false => exact ⟨0, a, rfl, ca⟩
    | true =>
      have more : opens rest ≠ 0 := by
        simpa [opens, ca] using some_
      obtain ⟨k, b, hk, cb⟩ := open_session rest more
      exact ⟨k + 1, b, by simpa using hk, cb⟩

/-! ## What failing a session leaves alone -/

/-- **The closing statements change neither the collection lock nor any
stored object.** -/
theorem closing_frame {a : Refine.Upload.State} {now : Nat} {v v' : Wire.State}
    (ran : Wire.run v (Refine.Upload.closing a now) = some v') :
    v'.reg.lock = v.reg.lock ∧ v'.reg.store = v.reg.store := by
  unfold Refine.Upload.closing at ran
  cases owns : a.owns with
  | false =>
    rw [owns] at ran
    cases run_one ran
    exact ⟨rfl, rfl⟩
  | true =>
    rw [owns] at ran
    obtain ⟨_, rest⟩ := Refine.Upload.run_cons.mp ran
    cases run_one rest
    exact ⟨rfl, rfl⟩

/-- Every closing statement is calm. -/
theorem closing_calm {a : Refine.Upload.State} {now : Nat} {x : Wire.Event}
    (mem : x ∈ Refine.Upload.closing a now) : Refine.Purge.Calm x := by
  rcases mem_closing mem with ⟨_, rfl⟩ | rfl
  · exact .inl ⟨_, rfl⟩
  · exact .inr ⟨_, _, _, _, rfl⟩

/-- The registry, the sessions, and the deletion operation after a
transaction the operation only observes. -/
theorem turn_frame {c c' : State} {xs : List Wire.Event} {cast : Cast tm}
    (done : turn tm c xs cast = some c') (none_ : cast.purge = none) :
    Wire.run c.wire xs = some c'.wire ∧
      (Refine.Upload.machine tm.upload).All xs c.sessions c'.sessions ∧
      Refine.Purge.machine.follows xs c.purge c'.purge := by
  simp only [turn] at done
  split at done
  · next wire _ _ _ _ _ _ _ hw hs _ _ hp _ _ _ =>
    cases done
    rw [none_] at hp
    exact ⟨hw, Watcher.each_sound _ 0 _ _ hs, Watcher.all_sound _ xs _ _ hp⟩
  · cases done

/-- **Failing a session keeps everything the deletion asks about and closes
one more session.** After the transaction the deletion operation's rows,
the collection lock, and every stored object are as they were, and fewer
sessions are open. -/
theorem fail_frame (good : Good w.core) (tied : Tied w) (sole : Sole w.core) {k : Nat}
    {a : Refine.Upload.State} (hk : w.core.sessions[k]? = some a)
    (live : a.up.phase.terminal = false) (open_ : w.core.purge.loc.phase ≠ .committed) :
    ∃ w', Run tm w w' ∧ w'.core.purge.loc = w.core.purge.loc ∧
      w'.core.wire.reg.lock = w.core.wire.reg.lock ∧
      w'.core.wire.reg.store = w.core.wire.reg.store ∧
      opens w'.core.sessions < opens w.core.sessions := by
  obtain ⟨w', b, done, _, hb, failed, free, _⟩ :=
    fail_accepted (tm := tm) good tied sole hk live open_
  have ran := done
  obtain ⟨i, hi⟩ : ∃ i, w.held[k]? = some i := by
    have lt : k < w.held.length := by
      rw [tied.lens]
      exact (List.getElem?_eq_some_iff.mp hk).1
    exact ⟨w.held[k], List.getElem?_eq_getElem lt⟩
  simp only [exec, hk, hi] at ran
  obtain ⟨c, turned, rfl⟩ := Option.map_eq_some_iff.mp ran
  obtain ⟨wire, sessions, purge⟩ := turn_frame turned rfl
  have statements : Refine.Upload.statements a (.step (.fail a.up.expires) a.up.expires) =
      Refine.Upload.closing a a.up.expires := rfl
  rw [statements] at wire sessions purge
  obtain ⟨lock, store⟩ := closing_frame wire
  have wasOpen : closed a = false := by
    simp [closed, live]
  have nowClosed : closed b = true := by
    simp [closed, failed, free, Oci.Upload.Phase.terminal]
  exact ⟨_, ⟨_, done⟩, Refine.Purge.follows_calm _ _ _ purge fun x hx => closing_calm hx,
    lock, store, opens_lt k _ _ sessions a b hk hb wasOpen nowClosed⟩

/-! ## The exits -/

/-- **Every session can be closed**, from every state reachable from the
empty registry in which the registry's deletion has not committed, leaving
the deletion operation's rows, the collection lock, and every stored object
as they were. -/
theorem Reached.sessions_can_all_close :
    ∀ (n : Nat) (w : World), Reached tm placements limit w → opens w.core.sessions = n →
      w.core.purge.loc.phase ≠ .committed →
      ∃ u, Reached tm placements limit u ∧ Star (Run tm) w u ∧
        u.core.sessions.all closed = true ∧ u.core.purge.loc = w.core.purge.loc ∧
        u.core.wire.reg.lock = w.core.wire.reg.lock ∧
        u.core.wire.reg.store = w.core.wire.reg.store := by
  intro n
  induction n using Nat.strongRecOn with
  | _ n ih =>
    intro w reached count open_
    by_cases zero : opens w.core.sessions = 0
    · exact ⟨w, reached, .refl _, opens_zero _ zero, rfl, rfl, rfl⟩
    · obtain ⟨k, a, hk, notClosed⟩ := open_session _ zero
      have live : a.up.phase.terminal = false := by
        cases ended : a.up.phase.terminal with
        | false => rfl
        | true =>
          have unowned := reached.tidy a (List.mem_iff_getElem?.mpr ⟨k, hk⟩) ended
          simp [closed, ended, unowned] at notClosed
      obtain ⟨w', step, loc, lock, store, fewer⟩ :=
        fail_frame (tm := tm) reached.good reached.tied reached.sole hk live open_
      obtain ⟨u, reachedU, path, ended, loc', lock', store'⟩ :=
        ih (opens w'.core.sessions) (count ▸ fewer) w' (Star.tail reached step) rfl
          (by rw [loc]; exact open_)
      exact ⟨u, reachedU, Star.head step path, ended, loc'.trans loc, lock'.trans lock,
        store'.trans store⟩

/-- A path followed by a possible exit is a possible exit. -/
theorem canReach_of_star {goal : World → Prop} {u : World} :
    ∀ {w : World}, Star (Run tm) w u → CanReach (Run tm) goal u → CanReach (Run tm) goal w := by
  intro w path
  induction path with
  | refl => exact id
  | tail _ step ih => exact fun rest => ih (CanReach.after step rest)

/-- **An empty, retired, unlocked registry can be deleted, from every state
reachable from the empty registry.** The composite first ends every session
that is still open, ends every repair plan and cancels every run that is
still planned (`Reached.can_quiesce`), then takes the fence, lists every
placement empty, and commits. No hypothesis is made on sessions, runs,
repair plans, or jobs. -/
theorem Reached.empty_registry_can_delete (reached : Reached tm placements limit w)
    (pending : w.core.purge.loc.phase = .pending) (retired : w.core.purge.loc.retired = true)
    (free : w.core.wire.reg.lock = none)
    (empty : ∀ p ∈ w.core.purge.loc.placements, ∀ d, w.core.wire.reg.store p d = none) :
    CanReach (Run tm) (fun w' => w'.core.purge.loc.phase = .committed) w := by
  obtain ⟨u, reachedU, path, ended, loc, lock, store⟩ :=
    Reached.sessions_can_all_close (opens w.core.sessions) w reached rfl
      (by rw [pending]; intro h; cases h)
  obtain ⟨v, reachedV, quiet, calm, loc', lock', store', ended'⟩ :=
    reachedU.can_quiesce (by rw [loc, pending]; intro h; cases h)
  refine canReach_of_star (path.trans quiet)
    (Reached.empty_can_delete reachedV ?_ ?_ ?_ (ended' ended) calm ?_)
  · rw [loc', loc]; exact pending
  · rw [loc', loc]; exact retired
  · rw [lock', lock]; exact free
  · intro p hp d
    rw [loc', loc] at hp
    rw [store', store]
    exact empty p hp d

end Hub.Oci.Registry
