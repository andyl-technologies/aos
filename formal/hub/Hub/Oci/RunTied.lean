import Hub.Oci.Run

/-!
# One registry, run from empty: reservations and sessions

`Hub.Oci.Refine.Quota` ties the ledger to the catalog: the committed
reservations are the catalogued blobs. This module ties the rest of the
ledger to the upload sessions, in the composite run from the empty registry
(`Hub.Oci.Registry.exec`), where a session and the ledger write together:
opening a session opens its reservation, an append reserves its bytes, an
inserting finish commits, and every other end releases.

`Tied` is the invariant:

* `row`: every session has a reservation for its digest. While the session
  is not terminal the reservation is `pending` or `reserved`; once the
  session is terminal it is `committed` or `released`.
* `owned`, `distinct`: every `pending` or `reserved` reservation is held by
  a session, and no two sessions hold the same reservation.

Together (`reservation_session`): a reservation that still holds bytes
against the limit without a catalogued blob belongs to exactly one session,
that session is not terminal, and it uploads the reservation's digest. And
(`terminal_holds_none`): a terminal session leaves no `pending` or
`reserved` reservation behind. With `Hub.Oci.Registry.quota_joined`, every
reservation that counts towards use is either a live session's or a
catalogued blob's.

`Tied` also carries the shape facts later proofs need: session ids are
distinct (`ids`), an action has at most one job (`jobs`), and there is one
`held` entry per session (`lens`).

## What the model had to decide

The catalog insert of a push names the bytes the session appended
(`uploaded`); the ledger's commit names the bytes the reservation holds.
`exec` runs both on one `catalog` statement, so the transaction is refused
unless the two agree. They do, because every append reserves exactly its
size in the same transaction, but that equality is checked by `exec` when
it runs and is not a field of `Tied`.

## Theorems

* `Watcher.each_get`: the part of each instance, by position.
* `sessionActor_run`, `ledgerActor_run`, `session_keys`, `job_keys`,
  `session_watched`, `ledger_all`, `ledger_watched`, `ledger_acted`,
  `turn_parts`, `turn_sessions`, `turn_jobs`: what a turn does to the
  sessions, the ledger, and the jobs.
* `next_open`, `next_reserve`, `next_release`, `next_commit`,
  `next_finalize`, `sweepRow_cases`: what each ledger step does to the
  rows.
* `quiet_phase`: a session step that carries no ledger step keeps the
  session terminal or not terminal.
* `back`, `keys_carry`, `Tied.carry`, `Tied.turn_same`, `Tied.settle`:
  preservation lemmas.

That every transaction preserves `Tied`, and what `Tied` says, is in
`Hub.Oci.RunLedger` (`exec_tied`, `Reached.tied`, `reservation_session`,
`terminal_holds_none`).
-/

namespace Hub.Oci.Registry

open Hub.Oci
open Hub.Oci.Quota (Reservation)

/-! ## What a turn does, by position -/

/-- The part of each instance, by position. -/
theorem Watcher.each_get {σ : Type} {m : Machine σ} (w : Watcher σ m)
    {who : Option (Nat × Actor σ m)} {xs : List Wire.Event} :
    ∀ (k : Nat) (as bs : List σ), w.each who xs k as = some bs →
      ∀ (j : Nat) (a : σ), as[j]? = some a →
        ∃ b, bs[j]? = some b ∧ w.part (Watcher.pick who (k + j)) xs a = some b
  | _, [], _, _, j, a, h => by simp at h
  | k, a0 :: rest, bs, done, j, a, h => by
    simp only [Watcher.each] at done
    split at done
    · next b more first others =>
      cases done
      cases j with
      | zero =>
        simp only [List.getElem?_cons_zero, Option.some.injEq] at h
        subst h
        exact ⟨b, rfl, first⟩
      | succ j =>
        obtain ⟨b', hb, hp⟩ := Watcher.each_get w (k + 1) rest more others j a
          (by simpa using h)
        refine ⟨b', by simpa using hb, ?_⟩
        rw [show k + (j + 1) = k + 1 + j by omega]
        exact hp
    · cases done

variable {tm : Timing}

/-- What a session actor computed is the session's own step. -/
theorem sessionActor_run {tu : Oci.Upload.Timing} {ev : Refine.Upload.Event}
    {a k : Refine.Upload.State} {mine : List Wire.Event}
    (ran : (sessionActor tu ev).run a = some (mine, k)) : Refine.Upload.next tu a ev = some k := by
  cases ev with
  | wire x => cases ran
  | send =>
    obtain ⟨k', done, eq⟩ := Option.map_eq_some_iff.mp ran
    cases eq
    exact done
  | step e now =>
    obtain ⟨k', done, eq⟩ := Option.map_eq_some_iff.mp ran
    cases eq
    exact done

/-- What a ledger actor computed is the ledger's own step. -/
theorem ledgerActor_run {ev : Refine.Quota.Event} {a k : Refine.Quota.State}
    {mine : List Wire.Event} (ran : (ledgerActor ev).run a = some (mine, k)) :
    Refine.Quota.next a ev = some k := by
  cases ev with
  | wire x => cases ran
  | open_ d =>
    cases ran
    rfl
  | reserve i n =>
    obtain ⟨k', done, eq⟩ := Option.map_eq_some_iff.mp ran
    cases eq
    exact done
  | release i =>
    obtain ⟨k', done, eq⟩ := Option.map_eq_some_iff.mp ran
    cases eq
    exact done
  | commit i children placed now =>
    obtain ⟨k', done, eq⟩ := Option.map_eq_some_iff.mp ran
    cases eq
    exact done
  | finalize r =>
    obtain ⟨k', done, eq⟩ := Option.map_eq_some_iff.mp ran
    cases eq
    exact done

/-- No step changes a session's id or the digest it uploads. -/
theorem session_keys {tu : Oci.Upload.Timing} {a b : Refine.Upload.State}
    (run : Star (Refine.Upload.Step tu) a b) : b.id = a.id ∧ b.digest = a.digest := by
  induction run with
  | refl => exact ⟨rfl, rfl⟩
  | tail _ step ih =>
    obtain ⟨ev, done⟩ := step
    refine ⟨Eq.trans ?_ ih.1, Eq.trans ?_ ih.2⟩ <;>
    · cases ev with
      | wire x =>
        simp only [Refine.Upload.next] at done
        split at done
        · cases done; rfl
        · cases done
      | send =>
        simp only [Refine.Upload.next] at done
        split at done
        · cases done; rfl
        · cases done
      | step e now =>
        simp only [Refine.Upload.next] at done
        split at done
        · obtain ⟨w, _, rfl⟩ := Option.map_eq_some_iff.mp done
          rfl
        · cases done

/-- No step changes which action a job belongs to. -/
theorem job_keys {tj : Hub.Job.Timing} {a b : Refine.Actions.State}
    (run : Star (Refine.Actions.Step tj) a b) : b.run = a.run ∧ b.index = a.index := by
  induction run with
  | refl => exact ⟨rfl, rfl⟩
  | tail _ step ih =>
    obtain ⟨e, _, rfl⟩ := step
    refine ⟨Eq.trans ?_ ih.1, Eq.trans ?_ ih.2⟩ <;>
    · cases e with
      | wire x => rfl
      | own w =>
        simp only [Refine.Actions.apply]
        split <;> rfl

/-- A session that only observes keeps its own row. -/
theorem session_watched {tu : Oci.Upload.Timing} {xs : List Wire.Event}
    {a b : Refine.Upload.State} (done : (sessionWatcher tu).part none xs a = some b) :
    b.up = a.up :=
  (follows_session tu xs a b (Watcher.all_sound _ xs a b done)).1

/-- A ledger that only observes keeps its rows. -/
theorem ledger_all : ∀ (xs : List Wire.Event) (a b : Refine.Quota.State),
    ledgerWatcher.all xs a = some b → b.ledger = a.ledger
  | [], a, b, done => by
    cases done
    rfl
  | x :: rest, a, b, done => by
    simp only [Watcher.all] at done
    split at done
    · next k first =>
      have one : k.ledger = a.ledger := by
        have first' : Refine.Quota.next a (.wire x) = some k := first
        simp only [Refine.Quota.next] at first'
        split at first'
        · cases first'; rfl
        · cases first'
      exact (ledger_all rest k b done).trans one
    · cases done

/-- A ledger with no step of its own in the transaction keeps its rows. -/
theorem ledger_watched {xs : List Wire.Event} {a b : Refine.Quota.State}
    (done : ledgerWatcher.part none xs a = some b) : b.ledger = a.ledger :=
  ledger_all xs a b done

/-- A ledger with a step of its own ends with the rows that step leaves. -/
theorem ledger_acted {ev : Refine.Quota.Event} {xs : List Wire.Event}
    {a b : Refine.Quota.State}
    (done : ledgerWatcher.part (some (ledgerActor ev)) xs a = some b) :
    ∃ k, Refine.Quota.next a ev = some k ∧ b.ledger = k.ledger := by
  simp only [Watcher.part] at done
  split at done
  · next mine k ran =>
    split at done
    · exact ⟨k, ledgerActor_run ran, ledger_all _ k b done⟩
    · cases done
  · cases done

/-- The parts of a turn this module reads. -/
theorem turn_parts {c c' : State} {xs : List Wire.Event} {cast : Cast tm}
    (done : turn tm c xs cast = some c') :
    (sessionWatcher tm.upload).each cast.session xs 0 c.sessions = some c'.sessions ∧
      ledgerWatcher.part cast.ledger xs c.quota = some c'.quota ∧
      (jobWatcher tm.job).each cast.job xs 0 c.jobs = some c'.jobs := by
  simp only [turn] at done
  split at done
  · next _ _ _ _ _ _ _ _ _ hs _ hq _ _ _ hj =>
    cases done
    exact ⟨hs, hq, hj⟩
  · cases done

/-- What a turn does to the sessions: none is added or removed, each keeps
its id and digest, and each took its part. -/
theorem turn_sessions {c c' : State} {xs : List Wire.Event} {cast : Cast tm}
    (done : turn tm c xs cast = some c') :
    c'.sessions.length = c.sessions.length ∧
      ∀ (j : Nat) (a : Refine.Upload.State), c.sessions[j]? = some a →
        ∃ b, c'.sessions[j]? = some b ∧ b.id = a.id ∧ b.digest = a.digest ∧
          (sessionWatcher tm.upload).part (Watcher.pick cast.session j) xs a = some b := by
  have each := (turn_parts done).1
  refine ⟨Watcher.each_length _ 0 _ _ each, fun j a ha => ?_⟩
  obtain ⟨b, hb, part⟩ := Watcher.each_get _ 0 _ _ each j a ha
  rw [Nat.zero_add] at part
  obtain ⟨id, digest⟩ :=
    session_keys (Machine.Acts.star _ (Watcher.part_sound _ part))
  exact ⟨b, hb, id, digest, part⟩

/-- What a turn does to the jobs: none is added or removed, and each still
belongs to its action. -/
theorem turn_jobs {c c' : State} {xs : List Wire.Event} {cast : Cast tm}
    (done : turn tm c xs cast = some c') :
    c'.jobs.length = c.jobs.length ∧
      ∀ (j : Nat) (a : Refine.Actions.State), c.jobs[j]? = some a →
        ∃ b, c'.jobs[j]? = some b ∧ b.run = a.run ∧ b.index = a.index := by
  have each := (turn_parts done).2.2
  refine ⟨Watcher.each_length _ 0 _ _ each, fun j a ha => ?_⟩
  obtain ⟨b, hb, part⟩ := Watcher.each_get _ 0 _ _ each j a ha
  obtain ⟨run, index⟩ := job_keys (Machine.Acts.star _ (Watcher.part_sound _ part))
  exact ⟨b, hb, run, index⟩

/-! ## What each ledger step does to the rows -/

/-- Opening a reservation appends a `pending` row. -/
theorem next_open {q k : Refine.Quota.State} {d : Nat}
    (done : Refine.Quota.next q (.open_ d) = some k) :
    k.ledger.rows = q.ledger.rows ++ [⟨d, 0, .pending⟩] := by
  cases done
  rfl

/-- Reserving rewrites one row to `reserved`. -/
theorem next_reserve {q k : Refine.Quota.State} {i n : Nat}
    (done : Refine.Quota.next q (.reserve i n) = some k) :
    ∃ r, q.ledger.rows[i]? = some r ∧
      k.ledger.rows = q.ledger.rows.set i { r with bytes := r.charge + n, phase := .reserved } := by
  simp only [Refine.Quota.next] at done
  split at done
  · next ok =>
    cases done
    simp only [Oci.Quota.guard, Bool.and_eq_true] at ok
    obtain ⟨r, found, _⟩ := Oci.Quota.rowIs_iff.mp ok.1
    exact ⟨r, found, by simp only [Oci.Quota.apply, found]⟩
  · cases done

/-- Releasing rewrites one row to `released`. -/
theorem next_release {q k : Refine.Quota.State} {i : Nat}
    (done : Refine.Quota.next q (.release i) = some k) :
    ∃ r, q.ledger.rows[i]? = some r ∧
      k.ledger.rows = q.ledger.rows.set i { r with phase := .released } := by
  simp only [Refine.Quota.next] at done
  split at done
  · next ok =>
    cases done
    simp only [Oci.Quota.guard] at ok
    obtain ⟨r, found, _⟩ := Oci.Quota.rowIs_iff.mp ok
    exact ⟨r, found, by simp only [Oci.Quota.apply, found]⟩
  · cases done

/-- Committing rewrites one row to `committed`. -/
theorem next_commit {q k : Refine.Quota.State} {i now : Nat} {children placed : List Nat}
    (done : Refine.Quota.next q (.commit i children placed now) = some k) :
    ∃ r, q.ledger.rows[i]? = some r ∧
      k.ledger.rows =
        q.ledger.rows.set i { r with bytes := r.charge + 0, phase := .committed } := by
  simp only [Refine.Quota.next] at done
  split at done
  · next row found =>
    split at done
    · cases done
      have len : i < q.ledger.rows.length := (List.getElem?_eq_some_iff.mp found).1
      exact ⟨row, found,
        by simp only [Oci.Quota.apply, found, List.getElem?_set_self len, List.set_set]⟩
    · cases done
  · cases done

/-- The finalize of a run sweeps the rows. -/
theorem next_finalize {q k : Refine.Quota.State} {r : Nat}
    (done : Refine.Quota.next q (.finalize r) = some k) :
    k.ledger.rows = q.ledger.rows.map (Refine.Quota.sweepRow q.wire.reg) := by
  simp only [Refine.Quota.next] at done
  split at done
  · cases done; rfl
  · cases done

/-- The sweep keeps a row's digest, and either keeps the row or turns a
`committed` row into a `released` one. -/
theorem sweepRow_cases (reg : Oci.State) (r : Reservation) :
    (Refine.Quota.sweepRow reg r).digest = r.digest ∧
      (Refine.Quota.sweepRow reg r = r ∨
        (r.phase = .committed ∧ (Refine.Quota.sweepRow reg r).phase = .released)) := by
  unfold Refine.Quota.sweepRow
  cases gone : Refine.Quota.removes reg r with
  | false => simp
  | true =>
    simp only [Refine.Quota.removes, Bool.and_eq_true, beq_iff_eq] at gone
    simp [gone.1]

/-- A session step that carries no ledger step leaves the session terminal
or not terminal, as it was. -/
theorem quiet_phase {tu : Oci.Upload.Timing} {up : Oci.Upload.State} {e : Oci.Upload.Event}
    {i now : Nat} {a : Refine.Upload.State} (none_ : ledgerFor i a now e = none)
    (ok : Oci.Upload.guard up e = true) :
    (Oci.Upload.apply tu up e).phase.terminal = up.phase.terminal := by
  cases e with
  | append k offset size => cases none_
  | finish claim at_ deduplicated => cases deduplicated <;> cases none_
  | cancel => cases none_
  | fail at_ => cases none_
  | claim at_ work =>
    simp only [Oci.Upload.guard, beq_iff_eq] at ok
    simp [Oci.Upload.apply, ok, Oci.Upload.Phase.terminal]
  | timeout k =>
    simp only [Oci.Upload.apply]
    split <;> rfl
  | _ => rfl

/-! ## The invariant -/

/-- How the ledger's reservations, the sessions, and the jobs line up. -/
structure Tied (w : World) : Prop where
  /-- There is one held reservation per session. -/
  lens : w.held.length = w.core.sessions.length
  /-- Every session has a reservation for its digest: `pending` or
  `reserved` while the session is not terminal, `committed` or `released`
  once it is. -/
  row : ∀ (k i : Nat) (a : Refine.Upload.State), w.core.sessions[k]? = some a →
    w.held[k]? = some i →
    ∃ r : Reservation, w.core.quota.ledger.rows[i]? = some r ∧ r.digest = a.digest ∧
      (a.up.phase.terminal = false → r.phase = .pending ∨ r.phase = .reserved) ∧
      (a.up.phase.terminal = true → r.phase = .committed ∨ r.phase = .released)
  /-- No two sessions hold the same reservation. -/
  distinct : ∀ (j k i : Nat), w.held[j]? = some i → w.held[k]? = some i → j = k
  /-- Every `pending` or `reserved` reservation is held by a session. -/
  owned : ∀ (i : Nat) (r : Reservation), w.core.quota.ledger.rows[i]? = some r →
    (r.phase = .pending ∨ r.phase = .reserved) → ∃ k : Nat, w.held[k]? = some i
  /-- Session ids are distinct. -/
  ids : ∀ (j k : Nat) (a b : Refine.Upload.State), w.core.sessions[j]? = some a →
    w.core.sessions[k]? = some b → a.id = b.id → j = k
  /-- An action has at most one job. -/
  jobs : ∀ (j k : Nat) (a b : Refine.Actions.State), w.core.jobs[j]? = some a →
    w.core.jobs[k]? = some b → (a.run, a.index) = (b.run, b.index) → j = k

/-- A position filled in a list is filled in a list of the same length. -/
theorem back {σ : Type} {as bs : List σ} (len : bs.length = as.length) {k : Nat} {b : σ}
    (hb : bs[k]? = some b) : ∃ a, as[k]? = some a :=
  ⟨as[k]'(len ▸ (List.getElem?_eq_some_iff.mp hb).1), List.getElem?_eq_getElem _⟩

/-- Distinct keys stay distinct when every instance keeps its key. -/
theorem keys_carry {σ κ : Type} (key : σ → κ) {as bs : List σ} (len : bs.length = as.length)
    (same : ∀ (j : Nat) (a : σ), as[j]? = some a → ∃ b, bs[j]? = some b ∧ key b = key a)
    (inj : ∀ (j k : Nat) (a b : σ), as[j]? = some a → as[k]? = some b → key a = key b → j = k) :
    ∀ (j k : Nat) (a b : σ), bs[j]? = some a → bs[k]? = some b → key a = key b → j = k := by
  intro j k a b ha hb eq
  obtain ⟨a0, ha0⟩ := back len ha
  obtain ⟨b0, hb0⟩ := back len hb
  obtain ⟨a', ha', ka⟩ := same j a0 ha0
  obtain ⟨b', hb', kb⟩ := same k b0 hb0
  rw [ha] at ha'
  rw [hb] at hb'
  cases ha'
  cases hb'
  exact inj j k a0 b0 ha0 hb0 (by rw [← ka, ← kb]; exact eq)

variable {w w' : World}

/-- The invariant carries over a change that keeps the list of held
reservations and each session's id and digest, provided every session's
reservation still matches the session and no unheld reservation became
`pending` or `reserved`. -/
theorem Tied.carry (tied : Tied w) (held : w'.held = w.held)
    (len : w'.core.sessions.length = w.core.sessions.length)
    (same : ∀ (j : Nat) (a : Refine.Upload.State), w.core.sessions[j]? = some a →
      ∃ b, w'.core.sessions[j]? = some b ∧ b.id = a.id ∧ b.digest = a.digest)
    (jlen : w'.core.jobs.length = w.core.jobs.length)
    (jsame : ∀ (j : Nat) (a : Refine.Actions.State), w.core.jobs[j]? = some a →
      ∃ b, w'.core.jobs[j]? = some b ∧ b.run = a.run ∧ b.index = a.index)
    (rows : ∀ (k i : Nat) (a b : Refine.Upload.State), w.core.sessions[k]? = some a →
      w'.core.sessions[k]? = some b → w.held[k]? = some i →
      ∃ r : Reservation, w'.core.quota.ledger.rows[i]? = some r ∧ r.digest = a.digest ∧
        (b.up.phase.terminal = false → r.phase = .pending ∨ r.phase = .reserved) ∧
        (b.up.phase.terminal = true → r.phase = .committed ∨ r.phase = .released))
    (owned : ∀ (i : Nat) (r : Reservation), w'.core.quota.ledger.rows[i]? = some r →
      (r.phase = .pending ∨ r.phase = .reserved) → ∃ k : Nat, w.held[k]? = some i) :
    Tied w' where
  lens := by rw [held, len]; exact tied.lens
  row := by
    intro k i b hb hi
    rw [held] at hi
    obtain ⟨a, ha⟩ := back len hb
    obtain ⟨b', hb', _, digest⟩ := same k a ha
    rw [hb] at hb'
    cases hb'
    obtain ⟨r, hr, dr, live, done⟩ := rows k i a b ha hb hi
    exact ⟨r, hr, dr.trans digest.symm, live, done⟩
  distinct := by rw [held]; exact tied.distinct
  owned := by rw [held]; exact owned
  ids := keys_carry (fun a => a.id) len
    (fun j a ha => let ⟨b, hb, id, _⟩ := same j a ha; ⟨b, hb, id⟩) tied.ids
  jobs := keys_carry (fun a => (a.run, a.index)) jlen
    (fun j a ha => let ⟨b, hb, run, index⟩ := jsame j a ha; ⟨b, hb, by rw [run, index]⟩) tied.jobs

/-- A turn in which the ledger has no step of its own and every session
stays terminal or not terminal preserves the invariant. -/
theorem Tied.turn_same (tied : Tied w) {c : State} {xs : List Wire.Event} {cast : Cast tm}
    (ran : turn tm w.core xs cast = some c) (noLedger : cast.ledger = none)
    (phases : ∀ (j : Nat) (a b : Refine.Upload.State), w.core.sessions[j]? = some a →
      (sessionWatcher tm.upload).part (Watcher.pick cast.session j) xs a = some b →
      b.up.phase.terminal = a.up.phase.terminal) :
    Tied { w with core := c } := by
  obtain ⟨len, sessions⟩ := turn_sessions ran
  obtain ⟨jlen, jobs⟩ := turn_jobs ran
  have ledger : c.quota.ledger = w.core.quota.ledger := by
    have part := (turn_parts ran).2.1
    rw [noLedger] at part
    exact ledger_watched part
  refine tied.carry rfl len (fun j a ha => let ⟨b, hb, id, dg, _⟩ := sessions j a ha;
    ⟨b, hb, id, dg⟩) jlen jobs ?_ ?_
  · intro k i a b ha hb hi
    obtain ⟨b', hb', _, _, part⟩ := sessions k a ha
    rw [show c.sessions[k]? = some b from hb] at hb'
    cases hb'
    obtain ⟨r, hr, dr, live, done⟩ := tied.row k i a ha hi
    have phase := phases k a b ha part
    refine ⟨r, (congrArg (fun l => l.rows[i]?) ledger).trans hr, dr, ?_, ?_⟩
    · intro h; exact live (phase ▸ h)
    · intro h; exact done (phase ▸ h)
  · intro i r hr open_
    exact tied.owned i r ((congrArg (fun l => l.rows[i]?) ledger).symm.trans hr) open_

/-- A turn in which one session steps and its reservation is rewritten to
match preserves the invariant: the session at `k` holds reservation `i`,
row `i` becomes `r'` with the same digest, the other sessions only observe,
and `r'` is `pending` or `reserved` exactly when the session is still not
terminal. -/
theorem Tied.settle (tied : Tied w) {c : State} {xs : List Wire.Event} {cast : Cast tm}
    (ran : turn tm w.core xs cast = some c) {k i : Nat} {act : Actor _ _}
    (who : cast.session = some (k, act)) (hi : w.held[k]? = some i) {r r' : Reservation}
    (hr : w.core.quota.ledger.rows[i]? = some r) (digest : r'.digest = r.digest)
    (rows : c.quota.ledger.rows = w.core.quota.ledger.rows.set i r')
    (fits : ∀ b, c.sessions[k]? = some b →
      (b.up.phase.terminal = false → r'.phase = .pending ∨ r'.phase = .reserved) ∧
      (b.up.phase.terminal = true → r'.phase = .committed ∨ r'.phase = .released)) :
    Tied { w with core := c } := by
  obtain ⟨len, sessions⟩ := turn_sessions ran
  obtain ⟨jlen, jobs⟩ := turn_jobs ran
  have here : i < w.core.quota.ledger.rows.length := (List.getElem?_eq_some_iff.mp hr).1
  refine tied.carry rfl len (fun j a ha => let ⟨b, hb, id, dg, _⟩ := sessions j a ha;
    ⟨b, hb, id, dg⟩) jlen jobs ?_ ?_
  · intro j ij a b ha hb hj
    obtain ⟨r0, hr0, dr0, live, done⟩ := tied.row j ij a ha hj
    by_cases same : j = k
    · subst same
      rw [hi] at hj
      cases hj
      rw [hr] at hr0
      cases hr0
      refine ⟨r', ?_, digest.trans dr0, fits b hb⟩
      show c.quota.ledger.rows[i]? = some r'
      rw [rows, List.getElem?_set_self here]
    · have other : ij ≠ i := fun eq => same (tied.distinct j k i (eq ▸ hj) hi)
      obtain ⟨b', hb', _, _, part⟩ := sessions j a ha
      rw [show c.sessions[j]? = some b from hb] at hb'
      cases hb'
      have watched : b.up = a.up := by
        rw [who] at part
        have ne : ¬ k = j := fun h => same h.symm
        simp only [Watcher.pick, ne, ↓reduceIte] at part
        exact session_watched part
      refine ⟨r0, ?_, dr0, ?_, ?_⟩
      · show c.quota.ledger.rows[ij]? = some r0
        rw [rows, List.getElem?_set_ne (Ne.symm other)]
        exact hr0
      · intro h; exact live (watched ▸ h)
      · intro h; exact done (watched ▸ h)
  · intro j rj hj open_
    by_cases same : j = i
    · exact ⟨k, same ▸ hi⟩
    · have old : w.core.quota.ledger.rows[j]? = some rj := by
        have hj' : c.quota.ledger.rows[j]? = some rj := hj
        rw [rows, List.getElem?_set_ne (Ne.symm same)] at hj'
        exact hj'
      exact tied.owned j rj old open_

end Hub.Oci.Registry
