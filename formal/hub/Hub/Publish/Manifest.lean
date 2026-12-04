import Hub.Sql.Guard
import Hub.Publish.Run

/-!
# The manifest session

A publication declares its objects before it uploads them. A large manifest
does not fit in one request, so the declaration is a resumable **session**:
the client begins it, appends chunks in order, and seals it. This module
specifies the session row of one publication generation.

## The row

`registry_publication_manifest_sessions` has one row per publication. It
holds the manifest digest the session was begun with, a state of `accepting`
or `sealed`, a lease (an **epoch** and an expiry), the receipt of every chunk
admitted so far, and, once sealed, the required placement set.

The model writes the manifest as the list of its chunk digests. That stands
for a collision-resistant digest over the whole manifest: two sessions have
the same digest exactly when they have the same chunks in the same order.

## Design decisions

**Begin is idempotent by generation and manifest.** The session's key is the
publication generation. Beginning again with the same manifest resumes the
session: it takes the lease over if the lease has run out on the caller's
clock, and it is a no-op on a sealed session. Beginning with a different
manifest under the same generation is refused, always. The same manifest
under a new generation is a different session and is allowed.

**The lease is a fence.** Taking the session over bumps the epoch, and every
append and seal carries the epoch its caller was given and commits only if it
is still the row's. An earlier holder is refused at the database whatever its
clock says. The expiry decides only when a takeover may happen; a holder
whose lease ran out and that nobody took over may continue. The epoch counter
is kept on the publication row, so it survives the session being dropped and
begun again.

**Chunks are admitted in strict order with a receipt each.** The next chunk
must have the next index. A chunk with an earlier index is a retry: it is
accepted, and changes nothing, exactly when its digest is the receipt stored
at that index. So a client that lost a reply can send the chunk again and
cannot change what was admitted.

**Seal re-derives the digest.** Seal is accepted only when the admitted
chunks are exactly the manifest the session was begun with. It freezes the
required placement set, which must not be empty, in the same write. A sealed
session is immutable; sealing it again is a no-op.

**A session ends with its publication.** `drop` removes the row when the
publication fails or is retired, so a session whose client sent a wrong
chunk, and can therefore never seal, is not kept forever.

## What backs each guard

`guards` lists every guard. All of them are predicates on the session row
that the same statement updates, or on its primary key.

## Theorems

* `check_iff`: the executable decision accepts exactly the allowed steps.
* `guards_backed`: every guard is backed.
* `Timing.standard_valid`: the standard lease satisfies its inequality.
* `Inv.initial`, `Inv.step`, `Inv.reach`: the invariant holds in every
  reachable state.
* `sealed_exact`: a sealed session admitted exactly its manifest and has a
  non-empty required placement set.
* `sealed_frozen`: no step but `drop` changes a sealed session.
* `generation_binds_manifest`: a generation's session cannot be begun again
  with another manifest.
* `stale_token_refused`: an append or seal with a token that is not the
  session's epoch is refused.
* `begin_fences_earlier_tokens`: after a begin that creates or takes over the
  session, every token issued before is refused.
* `out_of_order_refused`: a chunk beyond the next index is refused.
* `retry_exact`: a retried chunk is accepted exactly when it matches its
  receipt, and changes nothing.
* `can_seal`: an accepting session whose chunks so far are right can be
  sealed.
* `can_end`: every session can be removed.
-/

namespace Hub.Publish.Manifest

open Hub.Sql

/-! ## Timing -/

/-- The session lease, in seconds of the clock of whoever sets it. -/
structure Timing where
  /-- How long a begin or an append keeps the session. -/
  ttl : Nat
  deriving DecidableEq, Repr

/-- The inequality the lease must satisfy. -/
structure Timing.Valid (tm : Timing) : Prop where
  /-- A holder has time to send a chunk. -/
  ttl_pos : 0 < tm.ttl

/-- The Hub's fifteen-minute manifest session lease. -/
def Timing.standard : Timing := { ttl := 900 }

/-- The standard lease satisfies its inequality. -/
theorem Timing.standard_valid : Timing.standard.Valid := ⟨by decide⟩

/-! ## State -/

/-- The state of a session. -/
inductive Phase where
  /-- Chunks are being admitted. -/
  | accepting
  /-- The declaration is complete and frozen. -/
  | sealed
  deriving DecidableEq, Repr

/-- The session row. -/
structure Session where
  /-- The manifest the session was begun with, as its chunk digests. -/
  manifest : List Nat
  /-- `state`. -/
  phase : Phase
  /-- `lease_token`: the epoch of the current holder. -/
  epoch : Nat
  /-- `lease_expires_at`, on the clock of whoever set it. -/
  expires : Nat
  /-- The digest receipt of every admitted chunk, in order. -/
  receipts : List Nat
  /-- The required placement set, frozen at seal. -/
  required : List Nat
  deriving DecidableEq, Repr

/-- The session of one publication generation and the publication's epoch
counter. -/
structure State where
  /-- The session row, if there is one. -/
  session : Option Session
  /-- The number of epochs ever issued for this publication. -/
  epochs : Nat
  deriving DecidableEq, Repr

/-- One step of one actor. Clock readings are the actor's own. -/
inductive Event where
  /-- A client begins or resumes the session for a manifest. -/
  | begin (now : Nat) (manifest : List Nat)
  /-- The holder sends the chunk with an index and a digest. -/
  | append (token index digest now : Nat)
  /-- The holder seals the session with the required placement set. -/
  | seal (token : Nat) (required : List Nat)
  /-- The publication ended and its session is removed. -/
  | drop
  deriving DecidableEq, Repr

/-! ## Guards -/

/-- When a step may happen. -/
def Allowed (s : State) : Event → Prop
  | .begin now manifest =>
    match s.session with
    | none => True
    | some x =>
      x.manifest = manifest ∧ (x.phase = .sealed ∨ x.expires ≤ now)
  | .append token index digest _ =>
    match s.session with
    | none => False
    | some x =>
      x.phase = .accepting ∧ x.epoch = token ∧
        (index = x.receipts.length ∨ x.receipts[index]? = some digest)
  | .seal token required =>
    match s.session with
    | none => False
    | some x =>
      x.phase = .sealed ∨ (x.epoch = token ∧ x.receipts = x.manifest ∧ required ≠ [])
  | .drop => s.session.isSome = true

/-- Whether a step is allowed is decided by evaluating its guard. -/
instance (s : State) (e : Event) : Decidable (Allowed s e) := by
  cases e <;> unfold Allowed <;> cases s.session <;> infer_instance

/-- What a step does. -/
def apply (tm : Timing) (s : State) : Event → State
  | .begin now manifest =>
    match s.session with
    | none =>
      { session := some ⟨manifest, .accepting, s.epochs + 1, now + tm.ttl, [], []⟩,
        epochs := s.epochs + 1 }
    | some x =>
      if x.phase = .sealed then s
      else
        { session := some { x with epoch := s.epochs + 1, expires := now + tm.ttl },
          epochs := s.epochs + 1 }
  | .append _ index digest now =>
    match s.session with
    | none => s
    | some x =>
      if index = x.receipts.length then
        { s with session := some { x with receipts := x.receipts ++ [digest],
                                          expires := now + tm.ttl } }
      else s
  | .seal _ required =>
    match s.session with
    | none => s
    | some x =>
      if x.phase = .sealed then s
      else { s with session := some { x with phase := .sealed, required := required } }
  | .drop => { s with session := none }

/-- One step of the system. -/
def Step (tm : Timing) (s t : State) : Prop :=
  ∃ e, Allowed s e ∧ t = apply tm s e

/-- A publication with no session yet. -/
def State.initial : State := { session := none, epochs := 0 }

/-! ## Deciding steps -/

/-- Why a step is refused. -/
inductive Refusal where
  /-- There is no session. -/
  | noSession
  /-- The generation already has a session for another manifest. -/
  | generationReused
  /-- Another holder's lease has not run out on the caller's clock. -/
  | held
  /-- The session is sealed. -/
  | sealed
  /-- The token is not the session's epoch: the session was taken over. -/
  | staleToken
  /-- The chunk index is beyond the next index. -/
  | outOfOrder
  /-- A retried chunk does not match its receipt. -/
  | chunkMismatch
  /-- The admitted chunks are not the manifest the session was begun with. -/
  | digestMismatch
  /-- The required placement set is empty. -/
  | noPlacements
  deriving DecidableEq, Repr

/-- The reason a refused step is refused: the first condition that fails. -/
def reason (s : State) : Event → Refusal
  | .begin _ manifest =>
    match s.session with
    | none => .noSession
    | some x => if x.manifest ≠ manifest then .generationReused else .held
  | .append token index _ _ =>
    match s.session with
    | none => .noSession
    | some x =>
      if x.phase = .sealed then .sealed else if x.epoch ≠ token then .staleToken
      else if x.receipts.length < index then .outOfOrder else .chunkMismatch
  | .seal token required =>
    match s.session with
    | none => .noSession
    | some x =>
      if x.epoch ≠ token then .staleToken else if x.receipts ≠ x.manifest then .digestMismatch
      else if required = [] then .noPlacements else .sealed
  | .drop => .noSession

/-- Decides whether a step is allowed, and says why not. -/
def check : State → Event → Except Refusal Unit :=
  checkWith Allowed reason

/-- The executable decision accepts exactly the allowed steps. -/
theorem check_iff {s : State} {e : Event} : check s e = .ok () ↔ Allowed s e :=
  checkWith_iff

/-- Replays steps, recording a verdict for each. A refused step changes
nothing. -/
def trace (tm : Timing) : State → List Event → List (Except Refusal Unit) × State :=
  traceWith check (apply tm)

/-- Every guard of every transaction on the session row. -/
def guards : List GuardDecl :=
  [ ⟨"begin", "the generation has no session", .uniqueKey,
      "registry_publication_manifest_sessions(publication_id)"⟩,
    ⟨"begin", "the session has this manifest and its lease ran out", .compareAndSwap,
      "registry_publication_manifest_sessions.manifest_digest, lease_expires_at"⟩,
    ⟨"append", "the session is accepting and the token is its epoch", .compareAndSwap,
      "registry_publication_manifest_sessions.lease_token"⟩,
    ⟨"append", "the index is the next index", .compareAndSwap,
      "registry_publication_manifest_sessions.next_chunk_index"⟩,
    ⟨"append", "a retried chunk matches its receipt", .stableFact,
      "registry_publication_manifest_chunks rows are never updated"⟩,
    ⟨"seal", "the token is the epoch and the admitted chunks are the manifest", .compareAndSwap,
      "registry_publication_manifest_sessions.lease_token, state"⟩,
    ⟨"drop", "the publication failed or was retired", .lockedRow,
      "registry_publications.state"⟩ ]

/-- Every guard is backed. -/
theorem guards_backed : allBacked guards = true := by decide

/-! ## The invariant -/

/-- What holds of the session row in every reachable state. -/
structure Inv (s : State) : Prop where
  /-- The session's epoch was issued. -/
  epoch_issued : ∀ x, s.session = some x → x.epoch ≤ s.epochs
  /-- A sealed session admitted exactly its manifest and froze a non-empty
  required placement set. -/
  sealed_whole : ∀ x, s.session = some x → x.phase = .sealed →
    x.receipts = x.manifest ∧ x.required ≠ []

/-- A publication with no session satisfies the invariant. -/
theorem Inv.initial : Inv State.initial := by
  constructor <;> simp [State.initial]

variable {tm : Timing}

/-- Every step preserves the invariant. -/
theorem Inv.step {s t : State} (inv : Inv s) (step : Step tm s t) : Inv t := by
  obtain ⟨e, allowed, rfl⟩ := step
  obtain ⟨i1, i2⟩ := inv
  cases hs : s.session with
  | none => cases e <;> constructor <;> simp_all [Allowed, apply]
  | some x =>
    have h1 := i1 x hs
    have h2 := i2 x hs
    cases e <;> simp only [Allowed, hs] at allowed <;> constructor <;> simp only [apply, hs] <;>
      grind

/-- The invariant holds in every state reachable from one that satisfies it. -/
theorem Inv.reach {s t : State} (run : Star (Step tm) s t) (inv : Inv s) : Inv t := by
  induction run with
  | refl => exact inv
  | tail _ step ih => exact ih.step step

/-! ## Safety -/

/-- A sealed session admitted exactly the manifest it was begun with, chunk
for chunk, and its required placement set is not empty. -/
theorem sealed_exact {s : State} (inv : Inv s) {x : Session} (session : s.session = some x)
    (sealed : x.phase = .sealed) : x.receipts = x.manifest ∧ x.required ≠ [] :=
  inv.sealed_whole x session sealed

/-- No step but `drop` changes a sealed session. -/
theorem sealed_frozen {s : State} {x : Session} (session : s.session = some x)
    (sealed : x.phase = .sealed) {e : Event} (allowed : Allowed s e) (kept : e ≠ .drop) :
    apply tm s e = s := by
  cases e <;> simp only [Allowed, session] at allowed <;> simp only [apply, session] <;> grind

/-- A generation's session cannot be begun again with another manifest. -/
theorem generation_binds_manifest {s : State} {x : Session} (session : s.session = some x)
    {manifest : List Nat} (other : manifest ≠ x.manifest) (now : Nat) :
    ¬ Allowed s (.begin now manifest) := by
  simp only [Allowed, session]
  grind

/-- An append or a seal that carries a token other than the session's epoch
is refused while the session is accepting. -/
theorem stale_token_refused {s : State} {x : Session} (session : s.session = some x)
    (accepting : x.phase = .accepting) {token : Nat} (stale : token ≠ x.epoch)
    (index digest now : Nat) (required : List Nat) :
    ¬ Allowed s (.append token index digest now) ∧ ¬ Allowed s (.seal token required) := by
  simp only [Allowed, session]
  grind

/-- After a begin that creates the session or takes it over, every token
issued before is refused: the earlier holder is fenced. -/
theorem begin_fences_earlier_tokens {s : State} {now : Nat} {manifest : List Nat}
    (open_ : ∀ x, s.session = some x → x.phase = .accepting) {token : Nat}
    (earlier : token ≤ s.epochs) (index digest now' : Nat) :
    ¬ Allowed (apply tm s (.begin now manifest)) (.append token index digest now') := by
  cases hs : s.session with
  | none => simp only [Allowed, apply, hs]; omega
  | some x =>
    have := open_ x hs
    simp only [Allowed, apply, hs]
    grind

/-- A chunk beyond the next index is refused. -/
theorem out_of_order_refused {s : State} {x : Session} (session : s.session = some x)
    {index : Nat} (beyond : x.receipts.length < index) (token digest now : Nat) :
    ¬ Allowed s (.append token index digest now) := by
  simp only [Allowed, session]
  grind

/-- A retried chunk is accepted exactly when its digest is the receipt stored
at its index, and it changes nothing. -/
theorem retry_exact {s : State} {x : Session} (session : s.session = some x)
    (accepting : x.phase = .accepting) {index : Nat} (earlier : index < x.receipts.length)
    (digest now : Nat) :
    (Allowed s (.append x.epoch index digest now) ↔ x.receipts[index]? = some digest) ∧
      apply tm s (.append x.epoch index digest now) = s := by
  simp only [Allowed, apply, session]
  grind

/-! ## Exits -/

/-- An accepting session whose admitted chunks are a prefix of its manifest
can be sealed: the holder appends the rest and seals. -/
theorem can_seal (rest : List Nat) :
    ∀ (s : State) (x : Session), s.session = some x → x.phase = .accepting →
      x.receipts ++ rest = x.manifest →
      CanReach (Step tm) (fun t => ∃ y, t.session = some y ∧ y.phase = .sealed) s := by
  induction rest with
  | nil =>
    intro s x session accepting whole
    refine .after ⟨.seal x.epoch [0], ?_, rfl⟩ (.now ?_)
    · unfold Allowed
      rw [session]
      exact .inr ⟨rfl, by simpa using whole, by simp⟩
    · simp [apply, session, accepting]
  | cons d rest ih =>
    intro s x session accepting whole
    refine .after ⟨.append x.epoch x.receipts.length d 0, ?_, rfl⟩ ?_
    · unfold Allowed
      rw [session]
      exact ⟨accepting, rfl, .inl rfl⟩
    · exact ih _ { x with receipts := x.receipts ++ [d], expires := 0 + tm.ttl }
        (by simp [apply, session]) accepting (by simpa using whole)

/-- Every session can be removed: no session row outlives its publication. -/
theorem can_end (s : State) : CanReach (Step tm) (fun t => t.session = none) s := by
  cases hs : s.session with
  | none => exact .now hs
  | some x => exact .after ⟨.drop, by simp [Allowed, hs], rfl⟩ (.now rfl)

end Hub.Publish.Manifest
