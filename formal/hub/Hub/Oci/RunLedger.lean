import Hub.Oci.RunTied

/-!
# One registry, run from empty: every reservation has an owner

`Hub.Oci.RunTied` defines `Tied`, the invariant that lines the ledger's
reservations up with the upload sessions, and the lemmas that carry it over
a turn. This module proves it of every transaction of
`Hub.Oci.Registry.exec`, and so of every state reachable from the empty
registry, and reads off what it says.

Each kind of transaction is one case:

* opening a session appends a `pending` reservation and the session that
  holds it (`open_tied`);
* a session step with no ledger step keeps the session terminal or not
  (`session_quiet`);
* an append, an inserting finish, and every other end rewrite the session's
  reservation to `reserved`, `committed`, or `released`, which is what the
  session's new phase asks (`session_settle`);
* a finalize turns some `committed` reservations into `released` ones and
  touches no other (`finalize_tied`);
* every other transaction leaves the sessions' phases and the ledger alone.

## Theorems

* `session_acted`, `next_step`, `next_send`: what a session's own step does
  to its row.
* `app_old`, `app_new`: reading a list with one element appended.
* `session_quiet`, `session_settle`, `finalize_tied`, `open_tied`,
  `enqueue_tied`: the cases.
* `Tied.initial`, `exec_tied`, `Reached.tied`: the invariant holds in every
  state reachable from the empty registry.
* `reservation_session`: a `pending` or `reserved` reservation belongs to
  exactly one session, which is not terminal and uploads its digest.
* `terminal_holds_none`: a terminal session's reservation is `committed` or
  `released`.
-/

namespace Hub.Oci.Registry

open Hub.Oci
open Hub.Oci.Quota (Reservation)

variable {tm : Timing} {w w' : World}

/-! ## A session's own step -/

/-- A session with a step of its own ends with the row that step leaves. -/
theorem session_acted {tu : Oci.Upload.Timing} {ev : Refine.Upload.Event}
    {xs : List Wire.Event} {a b : Refine.Upload.State}
    (done : (sessionWatcher tu).part (some (sessionActor tu ev)) xs a = some b) :
    ∃ k, Refine.Upload.next tu a ev = some k ∧ b.up = k.up := by
  simp only [Watcher.part] at done
  split at done
  · next mine k ran =>
    split at done
    · exact ⟨k, sessionActor_run ran,
        (follows_session tu _ k b (Watcher.all_sound _ _ k b done)).1⟩
    · cases done
  · cases done

/-- An accepted session step passed the session's guard and changed its row
as the session protocol says. -/
theorem next_step {tu : Oci.Upload.Timing} {a k : Refine.Upload.State} {e : Oci.Upload.Event}
    {now : Nat} (done : Refine.Upload.next tu a (.step e now) = some k) :
    Oci.Upload.guard a.up e = true ∧ k.up = Oci.Upload.apply tu a.up e := by
  simp only [Refine.Upload.next] at done
  split at done
  · next ok =>
    simp only [Bool.and_eq_true] at ok
    obtain ⟨_, _, rfl⟩ := Option.map_eq_some_iff.mp done
    exact ⟨ok.1, rfl⟩
  · cases done

/-- Sending the object write does not change the session's row. -/
theorem next_send {tu : Oci.Upload.Timing} {a k : Refine.Upload.State}
    (done : Refine.Upload.next tu a .send = some k) : k.up = a.up := by
  simp only [Refine.Upload.next] at done
  split at done
  · cases done; rfl
  · cases done

/-- A position inside a list is unchanged by appending an element. -/
theorem app_old {α : Type} {l : List α} {x v : α} {j : Nat} (lt : j < l.length)
    (h : (l ++ [x])[j]? = some v) : l[j]? = some v := by
  rwa [List.getElem?_append_left lt] at h

/-- The only position past a list with one element appended is the new
one. -/
theorem app_new {α : Type} {l : List α} {x v : α} {j : Nat} (ge : ¬ j < l.length)
    (h : (l ++ [x])[j]? = some v) : j = l.length ∧ v = x := by
  rw [List.getElem?_append_right (Nat.le_of_not_lt ge)] at h
  cases hk : j - l.length with
  | zero =>
    rw [hk] at h
    simp only [List.getElem?_cons_zero, Option.some.injEq] at h
    exact ⟨by omega, h.symm⟩
  | succ m =>
    rw [hk] at h
    simp at h

/-! ## The cases -/

/-- A session step that carries no ledger step preserves the invariant. -/
theorem session_quiet (tied : Tied w) {c : State} {xs : List Wire.Event} {cast : Cast tm}
    (ran : turn tm w.core xs cast = some c) {k i now : Nat} {a : Refine.Upload.State}
    {e : Oci.Upload.Event} (hk : w.core.sessions[k]? = some a)
    (who : cast.session = some (k, sessionActor tm.upload (.step e now)))
    (noLedger : cast.ledger = none) (none_ : ledgerFor i a now e = none) :
    Tied { w with core := c } := by
  refine tied.turn_same ran noLedger ?_
  intro j a' b ha part
  rw [who] at part
  by_cases same : k = j
  · subst same
    rw [hk] at ha
    cases ha
    simp only [Watcher.pick, ↓reduceIte] at part
    obtain ⟨a1, stepped, up⟩ := session_acted part
    obtain ⟨ok, after⟩ := next_step stepped
    rw [up, after]
    exact quiet_phase none_ ok
  · simp only [Watcher.pick, same, ↓reduceIte] at part
    exact congrArg (fun u => u.phase.terminal) (session_watched part)

/-- A session step that rewrites the session's reservation to the phase its
own new phase asks preserves the invariant. `spec` says what the ledger step
does to row `i`; `fits` says the reservation's new phase matches the
session's. -/
theorem session_settle (tied : Tied w) {c : State} {xs : List Wire.Event} {cast : Cast tm}
    (ran : turn tm w.core xs cast = some c) {k i now : Nat} {a : Refine.Upload.State}
    {e : Oci.Upload.Event} {qe : Refine.Quota.Event} {phase : Oci.Quota.Phase}
    (hk : w.core.sessions[k]? = some a) (hi : w.held[k]? = some i)
    (who : cast.session = some (k, sessionActor tm.upload (.step e now)))
    (ledger : cast.ledger = some (ledgerActor qe))
    (spec : ∀ q q' : Refine.Quota.State, Refine.Quota.next q qe = some q' →
      ∃ r r' : Reservation, q.ledger.rows[i]? = some r ∧
        q'.ledger.rows = q.ledger.rows.set i r' ∧ r'.digest = r.digest ∧ r'.phase = phase)
    (fits : Oci.Upload.guard a.up e = true →
      ((Oci.Upload.apply tm.upload a.up e).phase.terminal = false →
        phase = .pending ∨ phase = .reserved) ∧
      ((Oci.Upload.apply tm.upload a.up e).phase.terminal = true →
        phase = .committed ∨ phase = .released)) :
    Tied { w with core := c } := by
  have part := (turn_parts ran).2.1
  rw [ledger] at part
  obtain ⟨q', stepped, after⟩ := ledger_acted part
  obtain ⟨r, r', hr, rows, digest, is⟩ := spec _ _ stepped
  refine tied.settle ran who hi hr digest (by rw [after]; exact rows) ?_
  intro b hb
  obtain ⟨b', hb', _, _, mine⟩ := (turn_sessions ran).2 k a hk
  rw [hb] at hb'
  cases hb'
  rw [who] at mine
  simp only [Watcher.pick, ↓reduceIte] at mine
  obtain ⟨a1, moved, up⟩ := session_acted mine
  obtain ⟨ok, to⟩ := next_step moved
  rw [up, to, is]
  exact fits ok

/-- The finalize of a run preserves the invariant: it releases some
committed reservations and touches no other. -/
theorem finalize_tied (tied : Tied w) {c : State} {r : Nat}
    (ran : turn tm w.core [.gc (.finalize r)] { ledger := some (ledgerActor (.finalize r)) } =
      some c) : Tied { w with core := c } := by
  obtain ⟨len, sessions⟩ := turn_sessions ran
  obtain ⟨jlen, jobs⟩ := turn_jobs ran
  obtain ⟨q', stepped, after⟩ := ledger_acted (turn_parts ran).2.1
  have rows : c.quota.ledger.rows =
      w.core.quota.ledger.rows.map (Refine.Quota.sweepRow w.core.quota.wire.reg) := by
    rw [after]
    exact next_finalize stepped
  refine tied.carry rfl len (fun j a ha => let ⟨b, hb, id, dg, _⟩ := sessions j a ha;
    ⟨b, hb, id, dg⟩) jlen jobs ?_ ?_
  · intro k i a b ha hb hi
    obtain ⟨b', hb', _, _, part⟩ := sessions k a ha
    rw [show c.sessions[k]? = some b from hb] at hb'
    cases hb'
    have up : b.up = a.up := session_watched part
    obtain ⟨r0, hr0, dr0, live, done⟩ := tied.row k i a ha hi
    obtain ⟨digest, kept | ⟨committed, released⟩⟩ :=
      sweepRow_cases w.core.quota.wire.reg r0
    all_goals
      refine ⟨Refine.Quota.sweepRow w.core.quota.wire.reg r0, ?_, digest.trans dr0, ?_, ?_⟩
    · show c.quota.ledger.rows[i]? = _
      rw [rows, List.getElem?_map, hr0, Option.map_some]
    · rw [kept, up]; exact live
    · rw [kept, up]; exact done
    · show c.quota.ledger.rows[i]? = _
      rw [rows, List.getElem?_map, hr0, Option.map_some]
    · intro h
      rw [up] at h
      rcases live h with p | p <;> rw [committed] at p <;> cases p
    · intro _; exact .inr released
  · intro i r' hr' open_
    have hr'' : (w.core.quota.ledger.rows.map
        (Refine.Quota.sweepRow w.core.quota.wire.reg))[i]? = some r' := rows ▸ hr'
    obtain ⟨r0, hr0, rfl⟩ := Refine.Quota.sweep_row hr''
    obtain ⟨_, kept | ⟨_, released⟩⟩ := sweepRow_cases w.core.quota.wire.reg r0
    · exact tied.owned i r0 hr0 (kept ▸ open_)
    · rcases open_ with p | p <;> rw [released] at p <;> cases p

/-- Opening a session preserves the invariant: the new session holds the
new `pending` reservation. -/
theorem open_tied (tied : Tied w) {c : State} {id digest placement expires : Nat}
    {children : List Nat} (fresh : (w.core.sessions.all fun a => a.id != id) = true)
    (ran : turn tm w.core [.gc (.addRoot .upload id digest)]
      { ledger := some (ledgerActor (.open_ digest)) } = some c) :
    Tied
      { core :=
          { c with
            sessions := c.sessions ++
              [Refine.Upload.State.opened w.core.wire id digest placement children expires] }
        held := w.held ++ [w.core.quota.ledger.rows.length]
        plans := w.plans } := by
  obtain ⟨len, sessions⟩ := turn_sessions ran
  obtain ⟨jlen, jobs⟩ := turn_jobs ran
  obtain ⟨q', stepped, after⟩ := ledger_acted (turn_parts ran).2.1
  have rows : c.quota.ledger.rows = w.core.quota.ledger.rows ++ [⟨digest, 0, .pending⟩] := by
    rw [after]
    exact next_open stepped
  -- An old session, read in the new state, with what it was before.
  have old : ∀ (k : Nat) (x : Refine.Upload.State), c.sessions[k]? = some x →
      ∃ a, w.core.sessions[k]? = some a ∧ x.id = a.id ∧ x.digest = a.digest ∧ x.up = a.up := by
    intro k x hx
    obtain ⟨a, ha⟩ := back len hx
    obtain ⟨b, hb, id', dg, part⟩ := sessions k a ha
    rw [hx] at hb
    cases hb
    exact ⟨a, ha, id', dg, session_watched part⟩
  -- An old held reservation is an existing row.
  have inside : ∀ (k i : Nat), w.held[k]? = some i → i < w.core.quota.ledger.rows.length := by
    intro k i hi
    have lt : k < w.core.sessions.length := tied.lens ▸ (List.getElem?_eq_some_iff.mp hi).1
    obtain ⟨r, hr, _⟩ := tied.row k i _ (List.getElem?_eq_getElem lt) hi
    exact (List.getElem?_eq_some_iff.mp hr).1
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩
  · show (w.held ++ [_]).length = (c.sessions ++ [_]).length
    rw [List.length_append, List.length_append, tied.lens, len]
    rfl
  · intro k i x hx hi
    have hx' : (c.sessions ++ [_])[k]? = some x := hx
    have hi' : (w.held ++ [_])[k]? = some i := hi
    show ∃ r : Reservation, c.quota.ledger.rows[i]? = some r ∧ _
    rw [rows]
    by_cases lt : k < c.sessions.length
    · have hx0 := app_old lt hx'
      have hi0 := app_old (by rw [tied.lens, ← len]; exact lt) hi'
      obtain ⟨a, ha, _, dg, up⟩ := old k x hx0
      obtain ⟨r, hr, dr, live, done⟩ := tied.row k i a ha hi0
      refine ⟨r, ?_, dr.trans dg.symm, ?_, ?_⟩
      · rw [List.getElem?_append_left (List.getElem?_eq_some_iff.mp hr).1]
        exact hr
      · rw [up]; exact live
      · rw [up]; exact done
    · obtain ⟨_, rfl⟩ := app_new lt hx'
      obtain ⟨_, rfl⟩ := app_new (by rw [tied.lens, ← len]; exact lt) hi'
      refine ⟨⟨digest, 0, .pending⟩, ?_, rfl, fun _ => .inl rfl, fun h => by cases h⟩
      rw [List.getElem?_append_right (Nat.le_refl _), Nat.sub_self]
      rfl
  · intro j k i hj hk
    have hj' : (w.held ++ [_])[j]? = some i := hj
    have hk' : (w.held ++ [_])[k]? = some i := hk
    by_cases lj : j < w.held.length <;> by_cases lk : k < w.held.length
    · exact tied.distinct j k i (app_old lj hj') (app_old lk hk')
    · have := inside j i (app_old lj hj')
      obtain ⟨_, rfl⟩ := app_new lk hk'
      omega
    · have := inside k i (app_old lk hk')
      obtain ⟨_, rfl⟩ := app_new lj hj'
      omega
    · exact (app_new lj hj').1.trans (app_new lk hk').1.symm
  · intro i r hr open_
    have hr' : c.quota.ledger.rows[i]? = some r := hr
    rw [rows] at hr'
    show ∃ k : Nat, (w.held ++ [_])[k]? = some i
    by_cases lt : i < w.core.quota.ledger.rows.length
    · obtain ⟨k, hk⟩ := tied.owned i r (app_old lt hr') open_
      exact ⟨k, by rw [List.getElem?_append_left (List.getElem?_eq_some_iff.mp hk).1]; exact hk⟩
    · obtain ⟨rfl, _⟩ := app_new lt hr'
      exact ⟨w.held.length,
        by rw [List.getElem?_append_right (Nat.le_refl _), Nat.sub_self]; rfl⟩
  · intro j k x y hx hy eq
    have hx' : (c.sessions ++ [_])[j]? = some x := hx
    have hy' : (c.sessions ++ [_])[k]? = some y := hy
    -- An old session's id is not the new one.
    have other : ∀ (n : Nat) (z : Refine.Upload.State), c.sessions[n]? = some z → z.id ≠ id := by
      intro n z hz same
      obtain ⟨a, ha, id', _⟩ := old n z hz
      have ne := List.all_eq_true.mp fresh a (List.mem_of_getElem? ha)
      simp only [bne_iff_ne, ne_eq] at ne
      exact ne (id'.symm.trans same)
    by_cases lj : j < c.sessions.length <;> by_cases lk : k < c.sessions.length
    · obtain ⟨a, ha, ia, _⟩ := old j x (app_old lj hx')
      obtain ⟨b, hb, ib, _⟩ := old k y (app_old lk hy')
      exact tied.ids j k a b ha hb (by rw [← ia, ← ib]; exact eq)
    · obtain ⟨_, rfl⟩ := app_new lk hy'
      exact absurd eq (other j x (app_old lj hx'))
    · obtain ⟨_, rfl⟩ := app_new lj hx'
      exact absurd eq.symm (other k y (app_old lk hy'))
    · exact (app_new lj hx').1.trans (app_new lk hy').1.symm
  · exact keys_carry (fun a => (a.run, a.index)) jlen
      (fun j a ha => let ⟨b, hb, run, index⟩ := jobs j a ha; ⟨b, hb, by rw [run, index]⟩)
      tied.jobs

/-- Creating the job of an action preserves the invariant: the action had
none. -/
theorem enqueue_tied (tied : Tied w) {r i : Nat} {payload : Oci.Actions.Target}
    (ok : enqueueable w.core r i = true) :
    Tied
      { w with
        core :=
          { w.core with
            jobs := w.core.jobs ++ [Refine.Actions.State.initial w.core.wire r i payload] } } := by
  refine ⟨tied.lens, tied.row, tied.distinct, tied.owned, tied.ids, ?_⟩
  intro j k x y hx hy eq
  have hx' : (w.core.jobs ++ [_])[j]? = some x := hx
  have hy' : (w.core.jobs ++ [_])[k]? = some y := hy
  have other : ∀ (n : Nat) (z : Refine.Actions.State), w.core.jobs[n]? = some z →
      (z.run, z.index) ≠ (r, i) := by
    intro n z hz same
    simp only [enqueueable, Bool.and_eq_true] at ok
    have ne := List.all_eq_true.mp ok.2 z (List.mem_of_getElem? hz)
    cases same
    simp at ne
  by_cases lj : j < w.core.jobs.length <;> by_cases lk : k < w.core.jobs.length
  · exact tied.jobs j k x y (app_old lj hx') (app_old lk hy') eq
  · obtain ⟨_, rfl⟩ := app_new lk hy'
    exact absurd eq (other j x (app_old lj hx'))
  · obtain ⟨_, rfl⟩ := app_new lj hx'
    exact absurd eq.symm (other k y (app_old lk hy'))
  · exact (app_new lj hx').1.trans (app_new lk hy').1.symm

/-! ## Every reachable state -/

/-- The empty registry satisfies the invariant. -/
theorem Tied.initial (placements : List Nat) (limit : Nat) :
    Tied (World.initial placements limit) where
  lens := rfl
  row := by intro k i a h; simp [World.initial] at h
  distinct := by intro j k i h; simp [World.initial] at h
  owned := by
    intro i r h
    simp [World.initial, Refine.Quota.State.initial, Oci.Quota.State.initial] at h
  ids := by intro j k a b h; simp [World.initial] at h
  jobs := by intro j k a b h; simp [World.initial] at h

/-- **Every transaction preserves the invariant.** -/
theorem exec_tied {l : Label} (tied : Tied w) (done : exec tm w l = some w') : Tied w' := by
  have quiet : ∀ {xs : List Wire.Event} {cast : Cast tm}, cast.ledger = none →
      cast.session = none →
      (turn tm w.core xs cast).map (fun c => ({ w with core := c } : World)) = some w' →
      Tied w' := by
    intro xs cast noLedger noSession h
    obtain ⟨c, ran, rfl⟩ := Option.map_eq_some_iff.mp h
    refine tied.turn_same ran noLedger ?_
    intro j a b _ part
    rw [noSession] at part
    exact congrArg (fun u => u.phase.terminal) (session_watched part)
  cases l with
  | open_ id digest placement children expires =>
    simp only [exec] at done
    split at done
    case isFalse => cases done
    next fresh =>
    obtain ⟨c, ran, rfl⟩ := Option.map_eq_some_iff.mp done
    exact open_tied tied fresh ran
  | session k e now =>
    simp only [exec] at done
    split at done
    case h_2 => cases done
    next a i hk hi =>
    obtain ⟨c, ran, rfl⟩ := Option.map_eq_some_iff.mp done
    cases e with
    | append n offset size =>
      refine session_settle (phase := .reserved) tied ran hk hi rfl rfl ?_ ?_
      · intro q q' stepped
        obtain ⟨r, hr, rows⟩ := next_reserve stepped
        exact ⟨r, _, hr, rows, rfl, rfl⟩
      · intro ok
        simp only [Oci.Upload.guard, Bool.and_eq_true, beq_iff_eq] at ok
        have active : (Oci.Upload.apply tm.upload a.up (.append n offset size)).phase = .active :=
          ok.1.1.1
        rw [active]
        exact ⟨fun _ => .inr rfl, fun h => by cases h⟩
    | finish claim at_ deduplicated =>
      cases deduplicated with
      | false =>
        refine session_settle (phase := .committed) tied ran hk hi rfl rfl ?_ ?_
        · intro q q' stepped
          obtain ⟨r, hr, rows⟩ := next_commit stepped
          exact ⟨r, _, hr, rows, rfl, rfl⟩
        · intro _
          exact ⟨fun h => (by cases h), fun _ => .inl rfl⟩
      | true =>
        refine session_settle (phase := .released) tied ran hk hi rfl rfl ?_ ?_
        · intro q q' stepped
          obtain ⟨r, hr, rows⟩ := next_release stepped
          exact ⟨r, _, hr, rows, rfl, rfl⟩
        · intro _
          exact ⟨fun h => (by cases h), fun _ => .inr rfl⟩
    | cancel =>
      refine session_settle (phase := .released) tied ran hk hi rfl rfl ?_ ?_
      · intro q q' stepped
        obtain ⟨r, hr, rows⟩ := next_release stepped
        exact ⟨r, _, hr, rows, rfl, rfl⟩
      · intro _
        exact ⟨fun h => (by cases h), fun _ => .inr rfl⟩
    | fail at_ =>
      refine session_settle (phase := .released) tied ran hk hi rfl rfl ?_ ?_
      · intro q q' stepped
        obtain ⟨r, hr, rows⟩ := next_release stepped
        exact ⟨r, _, hr, rows, rfl, rfl⟩
      · intro _
        exact ⟨fun h => (by cases h), fun _ => .inr rfl⟩
    | _ => exact session_quiet (i := i) tied ran hk rfl rfl rfl
  | send k =>
    simp only [exec] at done
    split at done
    case h_2 => cases done
    next a hk =>
    obtain ⟨c, ran, rfl⟩ := Option.map_eq_some_iff.mp done
    refine tied.turn_same ran rfl ?_
    intro j a' b ha part
    by_cases same : k = j
    · simp only [Watcher.pick, same, ↓reduceIte] at part
      obtain ⟨a1, sent, up⟩ := session_acted part
      rw [up, next_send sent]
    · simp only [Watcher.pick, same, ↓reduceIte] at part
      exact congrArg (fun u => u.phase.terminal) (session_watched part)
  | tag e now => exact quiet rfl rfl done
  | purge e =>
    simp only [exec] at done
    split at done
    · exact quiet rfl rfl done
    · cases done
  | build k e =>
    simp only [exec] at done
    split at done
    · exact quiet rfl rfl done
    · cases done
  | planRepair expires actions =>
    simp only [exec] at done
    split at done
    · cases done
      exact ⟨tied.lens, tied.row, tied.distinct, tied.owned, tied.ids, tied.jobs⟩
    · cases done
  | repair k e =>
    simp only [exec] at done
    split at done
    · exact quiet rfl rfl done
    · cases done
  | enqueue r i payload =>
    simp only [exec] at done
    split at done
    · next ok =>
      cases done
      exact enqueue_tied tied ok
    · cases done
  | job k wk =>
    simp only [exec] at done
    split at done
    · exact quiet rfl rfl done
    · cases done
  | finalize r =>
    obtain ⟨c, ran, rfl⟩ := Option.map_eq_some_iff.mp done
    exact finalize_tied tied ran
  | registry x =>
    obtain ⟨c, ran, rfl⟩ := Option.map_eq_some_iff.mp done
    have base : Tied { w with core := c } :=
      tied.turn_same ran rfl fun j a b _ part =>
        congrArg (fun u => u.phase.terminal) (session_watched part)
    exact ⟨base.lens, base.row, base.distinct, base.owned, base.ids, base.jobs⟩

/-- **The invariant holds in every state reachable from the empty
registry.** -/
theorem Reached.tied {placements : List Nat} {limit : Nat}
    (reached : Reached tm placements limit w) : Tied w :=
  Star.invariant (fun _ _ t st => let ⟨_, done⟩ := st; exec_tied t done) reached
    (Tied.initial placements limit)

/-! ## What the invariant says -/

/-- **A reservation that is `pending` or `reserved` belongs to exactly one
session**, and that session is not terminal and uploads the reservation's
digest. -/
theorem reservation_session (tied : Tied w) {i : Nat} {r : Reservation}
    (hr : w.core.quota.ledger.rows[i]? = some r)
    (open_ : r.phase = .pending ∨ r.phase = .reserved) :
    ∃ (k : Nat) (a : Refine.Upload.State), w.held[k]? = some i ∧
      w.core.sessions[k]? = some a ∧ a.digest = r.digest ∧ a.up.phase.terminal = false ∧
      ∀ k' : Nat, w.held[k']? = some i → k' = k := by
  obtain ⟨k, hk⟩ := tied.owned i r hr open_
  have lt : k < w.core.sessions.length := tied.lens ▸ (List.getElem?_eq_some_iff.mp hk).1
  obtain ⟨r0, hr0, dr0, _, done⟩ := tied.row k i _ (List.getElem?_eq_getElem lt) hk
  rw [hr] at hr0
  cases hr0
  refine ⟨k, _, hk, List.getElem?_eq_getElem lt, dr0.symm, ?_,
    fun k' hk' => tied.distinct k' k i hk' hk⟩
  cases term : (w.core.sessions[k]).up.phase.terminal with
  | false => rfl
  | true =>
    rcases done term with p | p <;> rcases open_ with o | o <;> rw [p] at o <;> cases o

/-- **A terminal session leaves no reservation behind**: its reservation is
`committed`, as the charge of the blob it catalogued, or `released`. -/
theorem terminal_holds_none (tied : Tied w) {k i : Nat} {a : Refine.Upload.State}
    (hk : w.core.sessions[k]? = some a) (hi : w.held[k]? = some i)
    (terminal : a.up.phase.terminal = true) :
    ∃ r : Reservation, w.core.quota.ledger.rows[i]? = some r ∧ r.digest = a.digest ∧
      (r.phase = .committed ∨ r.phase = .released) := by
  obtain ⟨r, hr, dr, _, done⟩ := tied.row k i a hk hi
  exact ⟨r, hr, dr, done terminal⟩

end Hub.Oci.Registry
