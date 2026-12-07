import Hub.Oci.RunLedger

/-!
# The charge of a reservation is the bytes its session uploaded

An upload session counts the bytes it has appended (`uploaded`), and the
organization's ledger holds a reservation for the session with the bytes it
has reserved. The two columns live in different tables and are written by
the same transactions: a chunk `append` adds its size to both. When the
session finishes by inserting the blob row, the session's `catalog`
statement names `uploaded` as the size of the row, and the ledger's commit
names the reservation's charge as the size of the same row. The transaction
is one `catalog` statement, so the two must agree or it is refused.

This module proves that they always agree. `Charged` is the invariant: the
reservation a session holds records exactly the bytes the session uploaded,
and while the session has not ended the reservation's charge against the
limit is that same number. It holds of the empty registry and every
transaction of the composite preserves it, so it holds in every reachable
state.

## Why two facts

A reservation is `pending` from the moment the session opens until its first
chunk is appended; a pending reservation charges nothing, whatever its
`bytes` column says, and the first `reserve` sets the column to the charge
plus the chunk. So "the column equals the session's count" is not
preserved on its own: it needs the charge to equal the count as well, which
says that a pending reservation belongs to a session that has uploaded
nothing. `Fits` carries both.

After the session ends the column keeps its value: a committed reservation
is the charge of the catalogued blob, at the uploaded size, and a released
one charges nothing. Collection later releases a committed reservation
without changing the column.

## What an implementer must do

Write the session's byte count and the reservation in the same transaction,
on every append, and never anywhere else. The catalog insert may then take
the size from either table.

## What backs each step

Nothing is guarded here. The invariant follows from the transactions of
`Hub.Oci.Registry.exec`: an `append` carries the ledger's `reserve` for the
same size, and the three ways a session ends carry the ledger's `commit` or
`release` of the session's own reservation, which `Hub.Oci.Registry.Tied`
says no other session holds.

## Theorems

* `quiet_uploaded`: a session step that carries no ledger step leaves the
  byte count as it was.
* `sweepRow_bytes`: the uncharge of a finalize keeps a reservation's bytes.
* `Charged.carry`, `Charged.turn_same`, `Charged.settle`, `session_quiet_charged`,
  `session_settle_charged`, `finalize_charged`, `open_charged`: preservation,
  by the kind of transaction.
* `Charged.initial`: the empty registry satisfies the invariant.
* `exec_charged`: every transaction preserves the invariant.
* `Reached.charged`: the invariant holds in every state reachable from the
  empty registry.
* `Reached.charge_is_uploaded`: the reservation of a session that has not
  ended charges exactly the bytes the session uploaded.
* `Reached.committed_is_uploaded`: the committed reservation of a finished
  session carries the bytes the session uploaded.
* `Reached.pending_uploaded_nothing`: a session whose reservation is still
  pending has uploaded nothing.
-/

namespace Hub.Oci.Registry

open Hub.Oci
open Hub.Oci.Quota (Reservation)

variable {tm : Timing} {w w' : World}

/-! ## The invariant -/

/-- A reservation records what a session uploaded: its bytes are the
session's byte count, and while the session has not ended its charge against
the limit is that count too. -/
def Fits (up : Oci.Upload.State) (res : Reservation) : Prop :=
  res.bytes = up.uploaded ∧ (up.phase.terminal = false → res.charge = up.uploaded)

/-- Every session's reservation records what the session uploaded. -/
structure Charged (w : World) : Prop where
  /-- The reservation a session holds fits the session. -/
  fits : ∀ (k i : Nat) (a : Refine.Upload.State) (res : Reservation),
    w.core.sessions[k]? = some a → w.held[k]? = some i →
    w.core.quota.ledger.rows[i]? = some res → Fits a.up res

/-! ## What the steps do to the two columns -/

/-- A session step that carries no ledger step leaves the byte count as it
was. -/
theorem quiet_uploaded {tu : Oci.Upload.Timing} {up : Oci.Upload.State} {e : Oci.Upload.Event}
    {i now : Nat} {a : Refine.Upload.State} (none_ : ledgerFor i a now e = none) :
    (Oci.Upload.apply tu up e).uploaded = up.uploaded := by
  cases e with
  | append k offset size => cases none_
  | timeout k =>
    simp only [Oci.Upload.apply]
    split <;> rfl
  | _ => rfl

/-- The uncharge of a finalize keeps a reservation's bytes. -/
theorem sweepRow_bytes (reg : Oci.State) (r : Reservation) :
    (Refine.Quota.sweepRow reg r).bytes = r.bytes := by
  unfold Refine.Quota.sweepRow
  split <;> rfl

/-! ## Preservation, by the kind of transaction -/

/-- The invariant carries over a change that keeps the list of held
reservations and the number of sessions, provided every session's
reservation still fits the session. -/
theorem Charged.carry (held : w'.held = w.held)
    (len : w'.core.sessions.length = w.core.sessions.length)
    (rows : ∀ (k i : Nat) (a b : Refine.Upload.State) (res : Reservation),
      w.core.sessions[k]? = some a → w'.core.sessions[k]? = some b → w.held[k]? = some i →
      w'.core.quota.ledger.rows[i]? = some res → Fits b.up res) :
    Charged w' := by
  refine ⟨fun k i b res hb hi hr => ?_⟩
  rw [held] at hi
  obtain ⟨a, ha⟩ := back len hb
  exact rows k i a b res ha hb hi hr

/-- A turn in which the ledger has no step of its own and every session
keeps its byte count, and stays terminal or not terminal, preserves the
invariant. -/
theorem Charged.turn_same (charged : Charged w) {c : State} {xs : List Wire.Event}
    {cast : Cast tm} (ran : turn tm w.core xs cast = some c) (noLedger : cast.ledger = none)
    (keeps : ∀ (j : Nat) (a b : Refine.Upload.State), w.core.sessions[j]? = some a →
      (sessionWatcher tm.upload).part (Watcher.pick cast.session j) xs a = some b →
      b.up.uploaded = a.up.uploaded ∧ b.up.phase.terminal = a.up.phase.terminal) :
    Charged { w with core := c } := by
  obtain ⟨len, sessions⟩ := turn_sessions ran
  have ledger : c.quota.ledger = w.core.quota.ledger := by
    have part := (turn_parts ran).2.1
    rw [noLedger] at part
    exact ledger_watched part
  refine Charged.carry (w := w) rfl len ?_
  intro k i a b res ha hb hi hr
  obtain ⟨b', hb', _, _, part⟩ := sessions k a ha
  rw [show c.sessions[k]? = some b from hb] at hb'
  cases hb'
  obtain ⟨count, phase⟩ := keeps k a b ha part
  have old := charged.fits k i a res ha hi
    ((congrArg (fun l => l.rows[i]?) ledger).symm.trans hr)
  exact ⟨old.1.trans count.symm, fun h => (old.2 (phase ▸ h)).trans count.symm⟩

/-- A turn in which one session steps and its reservation is rewritten to
fit it preserves the invariant: the session at `k` holds reservation `i`,
row `i` becomes `r'`, and the other sessions only observe. -/
theorem Charged.settle (tied : Tied w) (charged : Charged w) {c : State}
    {xs : List Wire.Event} {cast : Cast tm} (ran : turn tm w.core xs cast = some c)
    {k i : Nat} {act : Actor _ _} (who : cast.session = some (k, act))
    (hi : w.held[k]? = some i) {r' : Reservation}
    (rows : c.quota.ledger.rows = w.core.quota.ledger.rows.set i r')
    (fits : ∀ b, c.sessions[k]? = some b → Fits b.up r') :
    Charged { w with core := c } := by
  obtain ⟨len, sessions⟩ := turn_sessions ran
  refine Charged.carry (w := w) rfl len ?_
  intro j ij a b res ha hb hj hr
  have hr' : (w.core.quota.ledger.rows.set i r')[ij]? = some res := rows ▸ hr
  by_cases same : j = k
  · subst same
    rw [hi] at hj
    cases hj
    have lt : i < (w.core.quota.ledger.rows.set i r').length :=
      (List.getElem?_eq_some_iff.mp hr').1
    rw [List.length_set] at lt
    rw [List.getElem?_set_self lt] at hr'
    cases hr'
    exact fits b hb
  · have other : ij ≠ i := fun eq => same (tied.distinct j k i (eq ▸ hj) hi)
    rw [List.getElem?_set_ne (Ne.symm other)] at hr'
    obtain ⟨b', hb', _, _, part⟩ := sessions j a ha
    rw [show c.sessions[j]? = some b from hb] at hb'
    cases hb'
    have watched : b.up = a.up := by
      rw [who] at part
      have ne : ¬ k = j := fun h => same h.symm
      simp only [Watcher.pick, ne, ↓reduceIte] at part
      exact session_watched part
    rw [watched]
    exact charged.fits j ij a res ha hj hr'

/-- A session step that carries no ledger step preserves the invariant: it
is not an append, so the byte count is as it was. -/
theorem session_quiet_charged (charged : Charged w) {c : State} {xs : List Wire.Event}
    {cast : Cast tm} (ran : turn tm w.core xs cast = some c) {k i now : Nat}
    {a : Refine.Upload.State} {e : Oci.Upload.Event} (hk : w.core.sessions[k]? = some a)
    (who : cast.session = some (k, sessionActor tm.upload (.step e now)))
    (noLedger : cast.ledger = none) (none_ : ledgerFor i a now e = none) :
    Charged { w with core := c } := by
  refine charged.turn_same ran noLedger ?_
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
    exact ⟨quiet_uploaded none_, quiet_phase none_ ok⟩
  · simp only [Watcher.pick, same, ↓reduceIte] at part
    rw [session_watched part]
    exact ⟨rfl, rfl⟩

/-- A session step that carries a ledger step preserves the invariant when
the rewritten reservation fits the session after its step. `spec` says what
the ledger step does to row `i`, as a function `f` of the row; `fits` says
the result fits. -/
theorem session_settle_charged (tied : Tied w) (charged : Charged w) {c : State}
    {xs : List Wire.Event} {cast : Cast tm} (ran : turn tm w.core xs cast = some c)
    {k i now : Nat} {a : Refine.Upload.State} {e : Oci.Upload.Event}
    {qe : Refine.Quota.Event} {f : Reservation → Reservation}
    (hk : w.core.sessions[k]? = some a) (hi : w.held[k]? = some i)
    (who : cast.session = some (k, sessionActor tm.upload (.step e now)))
    (ledger : cast.ledger = some (ledgerActor qe))
    (spec : ∀ q q' : Refine.Quota.State, Refine.Quota.next q qe = some q' →
      ∃ r : Reservation, q.ledger.rows[i]? = some r ∧ q'.ledger.rows = q.ledger.rows.set i (f r))
    (fits : ∀ r : Reservation, Fits a.up r → Oci.Upload.guard a.up e = true →
      Fits (Oci.Upload.apply tm.upload a.up e) (f r)) :
    Charged { w with core := c } := by
  have part := (turn_parts ran).2.1
  rw [ledger] at part
  obtain ⟨q', stepped, after⟩ := ledger_acted part
  obtain ⟨r, hr, rows⟩ := spec _ _ stepped
  refine charged.settle tied ran who hi (r' := f r) (by rw [after]; exact rows) ?_
  intro b hb
  obtain ⟨b', hb', _, _, mine⟩ := (turn_sessions ran).2 k a hk
  rw [hb] at hb'
  cases hb'
  rw [who] at mine
  simp only [Watcher.pick, ↓reduceIte] at mine
  obtain ⟨a1, moved, up⟩ := session_acted mine
  obtain ⟨ok, to⟩ := next_step moved
  rw [up, to]
  exact fits r (charged.fits k i a r hk hi hr) ok

/-- The finalize of a run preserves the invariant: the uncharge keeps every
reservation's bytes and releases only committed reservations, which belong
to sessions that have ended. -/
theorem finalize_charged (tied : Tied w) (charged : Charged w) {c : State} {r : Nat}
    (ran : turn tm w.core [.gc (.finalize r)] { ledger := some (ledgerActor (.finalize r)) } =
      some c) : Charged { w with core := c } := by
  obtain ⟨len, sessions⟩ := turn_sessions ran
  obtain ⟨q', stepped, after⟩ := ledger_acted (turn_parts ran).2.1
  have rows : c.quota.ledger.rows =
      w.core.quota.ledger.rows.map (Refine.Quota.sweepRow w.core.quota.wire.reg) := by
    rw [after]
    exact next_finalize stepped
  refine Charged.carry (w := w) rfl len ?_
  intro k i a b res ha hb hi hr
  obtain ⟨b', hb', _, _, part⟩ := sessions k a ha
  rw [show c.sessions[k]? = some b from hb] at hb'
  cases hb'
  have up : b.up = a.up := session_watched part
  have hr' : (w.core.quota.ledger.rows.map
      (Refine.Quota.sweepRow w.core.quota.wire.reg))[i]? = some res := rows ▸ hr
  obtain ⟨r0, hr0, rfl⟩ := Refine.Quota.sweep_row hr'
  have old := charged.fits k i a r0 ha hi hr0
  rw [up]
  refine ⟨(sweepRow_bytes _ r0).trans old.1, fun live => ?_⟩
  obtain ⟨_, kept | ⟨committed, _⟩⟩ := sweepRow_cases w.core.quota.wire.reg r0
  · rw [kept]
    exact old.2 live
  · obtain ⟨r1, hr1, _, open_, _⟩ := tied.row k i a ha hi
    rw [hr0] at hr1
    cases hr1
    rcases open_ live with p | p <;> rw [committed] at p <;> cases p

/-- Opening a session preserves the invariant: the new session has uploaded
nothing and holds a new `pending` reservation of no bytes. -/
theorem open_charged (tied : Tied w) (charged : Charged w) {c : State}
    {id digest placement expires : Nat} {children : List Nat}
    (ran : turn tm w.core [.gc (.addRoot .upload id digest)]
      { ledger := some (ledgerActor (.open_ digest)) } = some c) :
    Charged
      { core :=
          { c with
            sessions := c.sessions ++
              [Refine.Upload.State.opened w.core.wire id digest placement children expires] }
        held := w.held ++ [w.core.quota.ledger.rows.length]
        plans := w.plans } := by
  obtain ⟨len, sessions⟩ := turn_sessions ran
  obtain ⟨q', stepped, after⟩ := ledger_acted (turn_parts ran).2.1
  have rows : c.quota.ledger.rows = w.core.quota.ledger.rows ++ [⟨digest, 0, .pending⟩] := by
    rw [after]
    exact next_open stepped
  refine ⟨fun k i x res hx hi hr => ?_⟩
  have hx' : (c.sessions ++ [_])[k]? = some x := hx
  have hi' : (w.held ++ [_])[k]? = some i := hi
  have hr' : (w.core.quota.ledger.rows ++ [⟨digest, 0, .pending⟩])[i]? = some res := rows ▸ hr
  by_cases lk : k < c.sessions.length
  · have lh : k < w.held.length := by rw [tied.lens, ← len]; exact lk
    have hxo := app_old lk hx'
    have hio := app_old lh hi'
    obtain ⟨a, ha⟩ := back len hxo
    obtain ⟨b, hb, _, _, part⟩ := sessions k a ha
    rw [hxo] at hb
    cases hb
    obtain ⟨r0, hr0, _⟩ := tied.row k i a ha hio
    have li : i < w.core.quota.ledger.rows.length := (List.getElem?_eq_some_iff.mp hr0).1
    rw [session_watched part]
    exact charged.fits k i a res ha hio (app_old li hr')
  · have lh : ¬ k < w.held.length := by rw [tied.lens, ← len]; exact lk
    obtain ⟨_, rfl⟩ := app_new lk hx'
    obtain ⟨_, rfl⟩ := app_new lh hi'
    obtain ⟨_, rfl⟩ := app_new (Nat.lt_irrefl _) hr'
    exact ⟨rfl, fun _ => rfl⟩

/-! ## Every reachable state -/

/-- The empty registry satisfies the invariant: it has no session. -/
theorem Charged.initial (placements : List Nat) (limit : Nat) :
    Charged (World.initial placements limit) :=
  ⟨by intro k i a res h; simp [World.initial] at h⟩

/-- **Every transaction preserves the invariant.** -/
theorem exec_charged {l : Label} (tied : Tied w) (charged : Charged w)
    (done : exec tm w l = some w') : Charged w' := by
  have quiet : ∀ {xs : List Wire.Event} {cast : Cast tm}, cast.ledger = none →
      cast.session = none →
      (turn tm w.core xs cast).map (fun c => ({ w with core := c } : World)) = some w' →
      Charged w' := by
    intro xs cast noLedger noSession h
    obtain ⟨c, ran, rfl⟩ := Option.map_eq_some_iff.mp h
    refine charged.turn_same ran noLedger ?_
    intro j a b _ part
    rw [noSession] at part
    rw [session_watched part]
    exact ⟨rfl, rfl⟩
  cases l with
  | open_ id digest placement children expires =>
    simp only [exec] at done
    split at done
    case isFalse => cases done
    obtain ⟨c, ran, rfl⟩ := Option.map_eq_some_iff.mp done
    exact open_charged tied charged ran
  | session k e now =>
    simp only [exec] at done
    split at done
    case h_2 => cases done
    next a i hk hi =>
    obtain ⟨c, ran, rfl⟩ := Option.map_eq_some_iff.mp done
    cases e with
    | append n offset size =>
      refine session_settle_charged
        (f := fun r => { r with bytes := r.charge + size, phase := .reserved })
        tied charged ran hk hi rfl rfl ?_ ?_
      · intro q q' stepped
        obtain ⟨r, hr, rows⟩ := next_reserve stepped
        exact ⟨r, hr, rows⟩
      · intro r old ok
        simp only [Oci.Upload.guard, Bool.and_eq_true, beq_iff_eq] at ok
        have live : a.up.phase.terminal = false := by rw [ok.1.1.1]; rfl
        have count : (Oci.Upload.apply tm.upload a.up (.append n offset size)).uploaded =
            a.up.uploaded + size := rfl
        have charge := old.2 live
        refine ⟨?_, fun _ => ?_⟩
        · show r.charge + size = _
          rw [count, charge]
        · show Reservation.charge { r with bytes := r.charge + size, phase := .reserved } = _
          rw [count, ← charge]
          rfl
    | finish claim at_ deduplicated =>
      cases deduplicated with
      | false =>
        refine session_settle_charged
          (f := fun r => { r with bytes := r.charge + 0, phase := .committed })
          tied charged ran hk hi rfl rfl ?_ ?_
        · intro q q' stepped
          obtain ⟨r, hr, rows⟩ := next_commit stepped
          exact ⟨r, hr, rows⟩
        · intro r old ok
          simp only [Oci.Upload.guard, Bool.and_eq_true, beq_iff_eq] at ok
          have live : a.up.phase.terminal = false := by rw [ok.1.1.1]; rfl
          exact ⟨old.2 live, fun h => by cases h⟩
      | true =>
        refine session_settle_charged (f := fun r => { r with phase := .released })
          tied charged ran hk hi rfl rfl ?_ ?_
        · intro q q' stepped
          obtain ⟨r, hr, rows⟩ := next_release stepped
          exact ⟨r, hr, rows⟩
        · intro r old _
          exact ⟨old.1, fun h => by cases h⟩
    | cancel =>
      refine session_settle_charged (f := fun r => { r with phase := .released })
        tied charged ran hk hi rfl rfl ?_ ?_
      · intro q q' stepped
        obtain ⟨r, hr, rows⟩ := next_release stepped
        exact ⟨r, hr, rows⟩
      · intro r old _
        exact ⟨old.1, fun h => by cases h⟩
    | fail at_ =>
      refine session_settle_charged (f := fun r => { r with phase := .released })
        tied charged ran hk hi rfl rfl ?_ ?_
      · intro q q' stepped
        obtain ⟨r, hr, rows⟩ := next_release stepped
        exact ⟨r, hr, rows⟩
      · intro r old _
        exact ⟨old.1, fun h => by cases h⟩
    | _ => exact session_quiet_charged (i := i) charged ran hk rfl rfl rfl
  | send k =>
    simp only [exec] at done
    split at done
    case h_2 => cases done
    next a hk =>
    obtain ⟨c, ran, rfl⟩ := Option.map_eq_some_iff.mp done
    refine charged.turn_same ran rfl ?_
    intro j a' b ha part
    by_cases same : k = j
    · simp only [Watcher.pick, same, ↓reduceIte] at part
      obtain ⟨a1, sent, up⟩ := session_acted part
      rw [up, next_send sent]
      exact ⟨rfl, rfl⟩
    · simp only [Watcher.pick, same, ↓reduceIte] at part
      rw [session_watched part]
      exact ⟨rfl, rfl⟩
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
      exact ⟨charged.fits⟩
    · cases done
  | repair k e =>
    simp only [exec] at done
    split at done
    · exact quiet rfl rfl done
    · cases done
  | enqueue r i payload =>
    simp only [exec] at done
    split at done
    · cases done
      exact ⟨charged.fits⟩
    · cases done
  | job k wk =>
    simp only [exec] at done
    split at done
    · exact quiet rfl rfl done
    · cases done
  | finalize r =>
    obtain ⟨c, ran, rfl⟩ := Option.map_eq_some_iff.mp done
    exact finalize_charged tied charged ran
  | registry x =>
    obtain ⟨c, ran, rfl⟩ := Option.map_eq_some_iff.mp done
    have base : Charged { w with core := c } :=
      charged.turn_same ran rfl fun j a b _ part => by
        rw [session_watched part]
        exact ⟨rfl, rfl⟩
    exact ⟨base.fits⟩

variable {placements : List Nat} {limit : Nat}

/-- **The invariant holds in every state reachable from the empty
registry.** -/
theorem Reached.charged (reached : Reached tm placements limit w) : Charged w :=
  (Star.invariant (inv := fun u => Tied u ∧ Charged u)
    (fun _ _ both st =>
      let ⟨_, done⟩ := st
      ⟨exec_tied both.1 done, exec_charged both.1 both.2 done⟩)
    reached ⟨Tied.initial placements limit, Charged.initial placements limit⟩).2

/-! ## What the invariant says -/

/-- **The reservation of a session that has not ended charges exactly the
bytes the session uploaded.** The catalog insert may take the size of the
row from the session or from the ledger: they are the same number. -/
theorem Reached.charge_is_uploaded (reached : Reached tm placements limit w) {k i : Nat}
    {a : Refine.Upload.State} {res : Reservation} (hk : w.core.sessions[k]? = some a)
    (hi : w.held[k]? = some i) (hr : w.core.quota.ledger.rows[i]? = some res)
    (live : a.up.phase.terminal = false) : res.charge = a.up.uploaded :=
  (reached.charged.fits k i a res hk hi hr).2 live

/-- **The committed reservation of a finished session carries the bytes the
session uploaded,** and keeps them after collection releases it: the bytes
column of a session's reservation is the session's byte count in every
reachable state. -/
theorem Reached.committed_is_uploaded (reached : Reached tm placements limit w) {k i : Nat}
    {a : Refine.Upload.State} {res : Reservation} (hk : w.core.sessions[k]? = some a)
    (hi : w.held[k]? = some i) (hr : w.core.quota.ledger.rows[i]? = some res) :
    res.bytes = a.up.uploaded :=
  (reached.charged.fits k i a res hk hi hr).1

/-- A session whose reservation is still `pending` has uploaded nothing. -/
theorem Reached.pending_uploaded_nothing (reached : Reached tm placements limit w) {k i : Nat}
    {a : Refine.Upload.State} {res : Reservation} (hk : w.core.sessions[k]? = some a)
    (hi : w.held[k]? = some i) (hr : w.core.quota.ledger.rows[i]? = some res)
    (live : a.up.phase.terminal = false) (pending : res.phase = .pending) :
    a.up.uploaded = 0 := by
  have charge := reached.charge_is_uploaded hk hi hr live
  rw [← charge]
  simp [Reservation.charge, pending]

end Hub.Oci.Registry
