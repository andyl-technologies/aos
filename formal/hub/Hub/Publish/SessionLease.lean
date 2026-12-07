import Hub.Publish.Manifest
import Hub.Publish.LeaseShape
import Hub.Publish.Refine

/-!
# The manifest session is a fenced lease

`Hub.Publish.Manifest` fences a manifest session with an epoch: `begin`
issues the next value of a counter, and `append` and `seal` commit only if
the token they carry is the session's epoch. This module proves that the
session row, read the right way, is the fenced lease of `Hub.Lease`, so the
lease's theorems hold of the session and need not be argued again.

## How to read the session as a lease

The lease's holder is the client that last began the session while it was
`accepting`; its token is the session's epoch and its expiry is the session's
`lease_expires_at`. A sealed session and a missing session are a free lease.
An actor is named by the epoch it was issued, so two clients are never
confused. The lease's lifetime is the session's (`leaseTiming`).

Each session step is matched by lease steps (`follow`):

```text
begin, no session                    acquire with the next counter value
begin, accepting and expired         acquire with the next counter value
begin, sealed                        nothing
append of the next chunk             write, then renew
append that repeats a stored chunk   write
seal of an accepting session         write, then release
seal of a sealed session             nothing
drop of an accepting session         release
drop of a sealed session             nothing
```

`follow_matches` proves the match: from related states, the lease steps are
allowed and end in related states. `session_simulates` states it as a
simulation, and `reachable_leased` gives, for every reachable session state,
a reachable lease state related to it. The lease's log then holds one entry
for every accepted `append` and every sealing `seal` (`follow_logs`), each
made by the actor holding the current token (`holder_step_is_lease_write`),
so `Hub.Lease.one_writer_per_generation` and `Hub.Lease.fenced_out` are
statements about the chunks a session admitted
(`chunks_one_holder_per_generation`).

## Where the session differs from the pattern

The session is stricter than the lease in three places. None weakens the
fence, and each is proved here directly.

* **A takeover must present the same manifest.** The lease may be taken by
  anyone once it has lapsed on the taker's clock. The session may be taken
  only by a client that begins it with the manifest it was created for
  (`session_stricter_than_lease`).
* **Sealing ends the lease.** A sealed session has no holder and can never be
  taken again: `begin` on it returns the sealed session and issues no token.
  The pattern has no such terminal state; the session reaches it by the
  holder's release in the same step as its last write.
* **`drop` is a release the holder does not make.** The session is deleted
  with its publication, by whoever ends the publication. In the lease this is
  the holder's release: the holder loses nothing it could still use, because
  after `drop` every token is refused (`drop_refuses_every_token`).

The session's `append` does not consult the clock, and neither does the
lease's write: a holder whose lease ran out and was not taken over may
continue in both.

## Theorems

* `leased_initial`: a publication with no session is a free lease that was
  never granted.
* `follow_matches`: the lease steps matched to a session step are allowed and
  end in related states.
* `session_simulates`: the relation is a simulation of the session by the
  lease.
* `reachable_leased`: every reachable session state is related to a reachable
  lease state, which satisfies the lease invariant.
* `holder_step_is_lease_write`: an accepted `append`, or `seal` of an
  accepting session, is a write the lease accepts from the actor holding the
  current token.
* `follow_logs`: the matched lease run records that step in the lease's log,
  under the session's epoch.
* `lease_refusal_refuses`: a step whose write the lease refuses is refused by
  the session.
* `superseded_holder_refused`: after a takeover, the previous holder's
  `append` and `seal` are refused.
* `chunks_one_holder_per_generation`: all writes recorded under one lease
  generation were made by one holder with one token.
* `session_stricter_than_lease`: a lapsed session is refused to a client with
  another manifest although the lease could be taken.
* `drop_refuses_every_token`: after `drop`, no `append` and no `seal` is
  accepted, whatever token it carries.
-/

namespace Hub.Publish.Manifest

open Hub.Publish.LeaseShape

/-- The lease a manifest session is read as. An actor is named by the epoch
it was issued, the token is that epoch, and the protected resource is the
last accepted `append` or `seal`. -/
abbrev SessionLease := Hub.Lease.State Nat Nat (Option Event)

/-- The lease constants of a session: its lifetime is the session's. The
other constants govern when a holder should stop acting on effects outside
the database; a session has none and never reads them. -/
def leaseTiming (tm : Timing) : Hub.Lease.Timing :=
  { ttl := tm.ttl, heartbeat := 1, margin := 0, skew := 0 }

/-- How a session state and a lease state correspond. -/
structure Leased (s : State) (l : SessionLease) : Prop where
  /-- No token above the epoch counter was ever granted. -/
  bounded : Bounded l s.epochs
  /-- An accepting session's epoch is the newest issued, and the client it
  was issued to holds the lease until the session's expiry. -/
  held : ∀ x, s.session = some x → x.phase = .accepting →
    x.epoch = s.epochs ∧ HeldBy l x.epoch ⟨x.epoch, x.expires⟩
  /-- A missing or sealed session is a free lease. -/
  free : (∀ x, s.session = some x → x.phase = .sealed) → l.holder = none

/-- The lease state after the lease steps matched to one session step. -/
def follow (tm : Timing) (s : State) (e : Event) (l : SessionLease) : SessionLease :=
  match s.session with
  | none =>
    match e with
    | .begin now _ =>
      Hub.Lease.apply (leaseTiming tm) l (.acquire (s.epochs + 1) now (s.epochs + 1))
    | _ => l
  | some x =>
    match x.phase with
    | .sealed => l
    | .accepting =>
      match e with
      | .begin now _ =>
        Hub.Lease.apply (leaseTiming tm) l (.acquire (s.epochs + 1) now (s.epochs + 1))
      | .append _ index _ now =>
        if index = x.receipts.length then
          Hub.Lease.apply (leaseTiming tm)
            (Hub.Lease.apply (leaseTiming tm) l (.write x.epoch now (some e))) (.renew x.epoch now)
        else Hub.Lease.apply (leaseTiming tm) l (.write x.epoch now (some e))
      | .seal _ _ =>
        Hub.Lease.apply (leaseTiming tm)
          (Hub.Lease.apply (leaseTiming tm) l (.write x.epoch 0 (some e))) (.release x.epoch)
      | .drop => Hub.Lease.apply (leaseTiming tm) l (.release x.epoch)

/-- A publication with no session is a lease that was never granted. -/
theorem leased_initial : Leased State.initial (Hub.Lease.State.initial none) :=
  ⟨fun _ h => (nomatch h), fun _ h => (nomatch h), fun _ => rfl⟩

variable {tm : Timing}

/-- The lease steps matched to a session step are allowed, in order, and end
in a lease state related to the session state after the step. -/
theorem follow_matches {s : State} {l : SessionLease} {e : Event} (rel : Leased s l)
    (allowed : Allowed s e) :
    Star (Hub.Lease.Step (leaseTiming tm)) l (follow tm s e l) ∧
      Leased (apply tm s e) (follow tm s e l) := by
  cases hs : s.session with
  | none =>
    have free := rel.free (by simp [hs])
    cases e with
    | «begin» now manifest =>
      have fol : follow tm s (.begin now manifest) l =
          Hub.Lease.apply (leaseTiming tm) l (.acquire (s.epochs + 1) now (s.epochs + 1)) := by
        simp [follow, hs]
      have app : apply tm s (.begin now manifest) =
          { session := some ⟨manifest, .accepting, s.epochs + 1, now + tm.ttl, [], []⟩,
            epochs := s.epochs + 1 } := by
        simp [apply, hs]
      rw [fol, app]
      refine ⟨.single (acquire_step rel.bounded (lapsed_free free now) _),
        acquire_bounded rel.bounded _ _, ?_, fun h => ?_⟩
      · intro x hx _
        cases hx
        exact ⟨rfl, acquire_held _ _ _ _⟩
      · have := h _ rfl
        simp at this
    | append token index digest now => simp [Allowed, hs] at allowed
    | «seal» token required => simp [Allowed, hs] at allowed
    | drop => simp [Allowed, hs] at allowed
  | some x =>
    cases hp : x.phase with
    | «sealed» =>
      have fol : follow tm s e l = l := by simp [follow, hs, hp]
      have free := rel.free (by intro y hy; rw [hs] at hy; cases hy; exact hp)
      rw [fol]
      refine ⟨.refl l, ?_⟩
      cases e with
      | «begin» now manifest =>
        have app : apply tm s (.begin now manifest) = s := by simp [apply, hs, hp]
        rw [app]; exact rel
      | append token index digest now => simp [Allowed, hs, hp] at allowed
      | «seal» token required =>
        have app : apply tm s (.seal token required) = s := by simp [apply, hs, hp]
        rw [app]; exact rel
      | drop =>
        exact ⟨rel.bounded, fun _ h => (nomatch h), fun _ => free⟩
    | accepting =>
      obtain ⟨newest, held⟩ := rel.held x hs hp
      cases e with
      | «begin» now manifest =>
        have past : x.expires ≤ now := by
          simp only [Allowed, hs, hp] at allowed
          exact allowed.2.resolve_left (by decide)
        have fol : follow tm s (.begin now manifest) l =
            Hub.Lease.apply (leaseTiming tm) l (.acquire (s.epochs + 1) now (s.epochs + 1)) := by
          simp [follow, hs, hp]
        have app : apply tm s (.begin now manifest) =
            { session := some { x with epoch := s.epochs + 1, expires := now + tm.ttl },
              epochs := s.epochs + 1 } := by
          simp [apply, hs, hp]
        rw [fol, app]
        refine ⟨.single (acquire_step rel.bounded (held.lapsed past) _),
          acquire_bounded rel.bounded _ _, ?_, fun h => ?_⟩
        · intro y hy _
          cases hy
          exact ⟨rfl, acquire_held _ _ _ _⟩
        · have := h _ rfl
          simp [hp] at this
      | append token index digest now =>
        by_cases next : index = x.receipts.length
        · have fol : follow tm s (.append token index digest now) l =
              Hub.Lease.apply (leaseTiming tm)
                (Hub.Lease.apply (leaseTiming tm) l
                  (.write x.epoch now (some (.append token index digest now))))
                (.renew x.epoch now) := by
            simp [follow, hs, hp, next]
          have app : apply tm s (.append token index digest now) =
              { s with session := some { x with receipts := x.receipts ++ [digest],
                                                expires := now + tm.ttl } } := by
            simp [apply, hs, next]
          have wrote := write_held (tm := leaseTiming tm) held held now
            (some (.append token index digest now))
          rw [fol, app]
          refine ⟨.tail (.single (write_step held _ _)) (renew_step wrote now),
            renew_bounded wrote (write_bounded held rel.bounded _ _) now, ?_, fun h => ?_⟩
          · intro y hy _
            cases hy
            exact ⟨newest, renew_held wrote now⟩
          · have := h _ rfl
            simp [hp] at this
        · have fol : follow tm s (.append token index digest now) l =
              Hub.Lease.apply (leaseTiming tm) l
                (.write x.epoch now (some (.append token index digest now))) := by
            simp [follow, hs, hp, next]
          have app : apply tm s (.append token index digest now) = s := by
            simp [apply, hs, next]
          rw [fol, app]
          refine ⟨.single (write_step held _ _), write_bounded held rel.bounded _ _, ?_,
            fun h => ?_⟩
          · intro y hy _
            rw [hs] at hy
            cases hy
            exact ⟨newest, write_held held held _ _⟩
          · have := h x hs
            simp [hp] at this
      | «seal» token required =>
        have fol : follow tm s (.seal token required) l =
            Hub.Lease.apply (leaseTiming tm)
              (Hub.Lease.apply (leaseTiming tm) l
                (.write x.epoch 0 (some (.seal token required))))
              (.release x.epoch) := by
          simp [follow, hs, hp]
        have app : apply tm s (.seal token required) =
            { s with session := some { x with phase := .sealed, required := required } } := by
          simp [apply, hs, hp]
        have wrote := write_held (tm := leaseTiming tm) held held 0
          (some (.seal token required))
        rw [fol, app]
        refine ⟨.tail (.single (write_step held _ _)) (release_step wrote),
          release_bounded (write_bounded held rel.bounded _ _) _, ?_, fun _ => rfl⟩
        intro y hy accepting
        cases hy
        cases accepting
      | drop =>
        have fol : follow tm s .drop l =
            Hub.Lease.apply (leaseTiming tm) l (.release x.epoch) := by
          simp [follow, hs, hp]
        rw [fol]
        exact ⟨.single (release_step held), release_bounded rel.bounded _,
          fun _ h => (nomatch h), fun _ => rfl⟩

/-- The manifest session is simulated by the fenced lease. -/
theorem session_simulates :
    Simulates (Step tm) (Hub.Lease.Step (leaseTiming tm)) Leased := by
  rintro s _ l rel ⟨e, allowed, rfl⟩
  exact ⟨follow tm s e l, follow_matches rel allowed⟩

/-- Every reachable session state is related to a reachable state of the
lease, and that lease state satisfies the lease's invariant. -/
theorem reachable_leased {s : State} (run : Star (Step tm) State.initial s) :
    ∃ l : SessionLease,
      Star (Hub.Lease.Step (leaseTiming tm)) (Hub.Lease.State.initial none) l ∧ Leased s l ∧
        Hub.Lease.Inv l :=
  session_simulates.transport (fun _ _ inv step => Hub.Lease.Inv.step inv step) run
    leased_initial (Hub.Lease.Inv.initial none)

/-! ## The session's writes are the lease's writes -/

/-- An accepted `append`, or an accepted `seal` of an accepting session, is a
write the lease accepts from the actor holding the current token: the token
the step carries names the lease's holder. -/
theorem holder_step_is_lease_write {s : State} {l : SessionLease} (rel : Leased s l)
    {x : Session} (session : s.session = some x) (accepting : x.phase = .accepting)
    {token : Nat} (index digest now : Nat) (required : List Nat)
    (allowed : Allowed s (.append token index digest now) ∨ Allowed s (.seal token required))
    (reading : Nat) (v : Option Event) :
    Hub.Lease.Allowed l (.write token reading v) := by
  have held := (rel.held x session accepting).2
  have same : x.epoch = token := by
    simp only [Allowed, session, accepting] at allowed
    rcases allowed with a | a
    · exact a.2.1
    · exact (a.resolve_left (by decide)).1
  exact same ▸ held.holds

/-- The lease run matched to an accepted `append`, or to a `seal` of an
accepting session, records the step in the lease's log, made by the holder
under the session's epoch and the lease's current generation. -/
theorem follow_logs {s : State} {l : SessionLease} (rel : Leased s l) {x : Session}
    (session : s.session = some x) (accepting : x.phase = .accepting) {e : Event}
    (write : (∃ token index digest now, e = .append token index digest now) ∨
      ∃ token required, e = .seal token required) :
    ⟨x.epoch, x.epoch, l.generation, some e⟩ ∈ (follow tm s e l).log := by
  have held := (rel.held x session accepting).2
  rcases write with ⟨token, index, digest, now, rfl⟩ | ⟨token, required, rfl⟩
  · by_cases next : index = x.receipts.length
    · have wrote := write_held (tm := leaseTiming tm) held held now
        (some (.append token index digest now))
      have fol : follow tm s (.append token index digest now) l =
          Hub.Lease.apply (leaseTiming tm)
            (Hub.Lease.apply (leaseTiming tm) l
              (.write x.epoch now (some (.append token index digest now))))
            (.renew x.epoch now) := by
        simp [follow, session, accepting, next]
      rw [fol, renew_log wrote, write_eq held]
      exact List.mem_cons_self
    · have fol : follow tm s (.append token index digest now) l =
          Hub.Lease.apply (leaseTiming tm) l
            (.write x.epoch now (some (.append token index digest now))) := by
        simp [follow, session, accepting, next]
      rw [fol, write_eq held]
      exact List.mem_cons_self
  · have fol : follow tm s (.seal token required) l =
        Hub.Lease.apply (leaseTiming tm)
          (Hub.Lease.apply (leaseTiming tm) l
            (.write x.epoch 0 (some (.seal token required))))
          (.release x.epoch) := by
      simp [follow, session, accepting]
    rw [fol]
    change _ ∈ (Hub.Lease.apply (leaseTiming tm) l
      (.write x.epoch 0 (some (.seal token required)))).log
    rw [write_eq held]
    exact List.mem_cons_self

/-- A step whose write the lease refuses is refused by the session. -/
theorem lease_refusal_refuses {s : State} {l : SessionLease} (rel : Leased s l) {x : Session}
    (session : s.session = some x) (accepting : x.phase = .accepting) {token reading : Nat}
    {v : Option Event} (refused : Hub.Lease.check l (.write token reading v) ≠ .ok ())
    (index digest now : Nat) (required : List Nat) :
    ¬ Allowed s (.append token index digest now) ∧ ¬ Allowed s (.seal token required) := by
  constructor <;> intro allowed <;> apply refused <;> apply Hub.Lease.check_complete
  · exact holder_step_is_lease_write rel session accepting index digest now required
      (.inl allowed) reading v
  · exact holder_step_is_lease_write rel session accepting index digest now required
      (.inr allowed) reading v

/-- After a takeover, the previous holder is superseded in the lease, and the
session refuses its `append` and `seal`: the lease's
`superseded_write_refused` carried to the session row. -/
theorem superseded_holder_refused {s : State} {l : SessionLease} (rel : Leased s l)
    {x : Session} (session : s.session = some x) (accepting : x.phase = .accepting)
    {old : Nat} {c : Hub.Lease.Claim Nat} (remembers : l.memory old = some c)
    (stale : c.token ≠ x.epoch) (index digest now : Nat) (required : List Nat) :
    ¬ Allowed s (.append old index digest now) ∧ ¬ Allowed s (.seal old required) := by
  have held := (rel.held x session accepting).2
  have refused : Hub.Lease.check l (.write old 0 (none : Option Event)) = .error .superseded :=
    Hub.Lease.superseded_write_refused 0 none remembers (by
      intro h hh
      rw [held.1] at hh
      cases hh
      exact fun same => stale same.symm)
  exact lease_refusal_refuses rel session accepting (by rw [refused]; simp) index digest now
    required

/-- For every reachable session state there is a related lease state in whose
log all writes recorded under one generation were made by one holder with one
token: the chunks a session admitted between two takeovers came from one
client. -/
theorem chunks_one_holder_per_generation {s : State} (run : Star (Step tm) State.initial s) :
    ∃ l : SessionLease, Leased s l ∧
      ∀ c ∈ l.log, ∀ c' ∈ l.log, c.generation = c'.generation →
        c.actor = c'.actor ∧ c.token = c'.token := by
  obtain ⟨l, _, rel, inv⟩ := reachable_leased run
  exact ⟨l, rel, fun c hc c' hc' same => Hub.Lease.one_writer_per_generation inv hc hc' same⟩

/-! ## Where the session is stricter -/

/-- A lapsed accepting session is refused to a client that begins it with
another manifest, at every reading, although the lease it is read as could be
taken at that reading. -/
theorem session_stricter_than_lease {s : State} {l : SessionLease} (rel : Leased s l)
    {x : Session} (session : s.session = some x) (accepting : x.phase = .accepting)
    {now : Nat} (past : x.expires ≤ now) {manifest : List Nat} (other : x.manifest ≠ manifest)
    (a : Nat) :
    Hub.Lease.Allowed l (.acquire a now (s.epochs + 1)) ∧ ¬ Allowed s (.begin now manifest) := by
  have held := (rel.held x session accepting).2
  refine ⟨⟨held.lapsed past, rel.bounded.unused⟩, ?_⟩
  simp only [Allowed, session]
  exact fun h => other h.1

/-- After `drop` no `append` and no `seal` is accepted, whatever token it
carries: deleting the session takes nothing from a holder that it could
still use. -/
theorem drop_refuses_every_token (s : State) (token index digest now : Nat)
    (required : List Nat) :
    ¬ Allowed (apply tm s .drop) (.append token index digest now) ∧
      ¬ Allowed (apply tm s .drop) (.seal token required) := by
  simp [Allowed, apply]

end Hub.Publish.Manifest
