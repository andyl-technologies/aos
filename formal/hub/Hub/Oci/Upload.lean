import Hub.Base
import Hub.Sql.Guard

/-!
# The blob upload session

One resumable upload (`oci_upload_sessions`): its chunks and their staging
objects, its completion claim, and its quota reservation. Any replica can
continue any session, a replica can stop at any instant, and requests to the
object store can arrive late.

```text
 active --claim--> completing --finish--> complete
   |                  |  ^
   | cancel           |  +-- renew (holder) / takeover (after expiry)
   v                  v
 cancelled          failed  <--fail (expired)-- active | completing
```

## Chunks: intent before write

Bytes reach a staging object before the database knows the chunk. A crash
between the two must not leave an object nobody will ever look for. So the
order is:

1. `intend`: the session records the next staging key (`oci_upload_chunks`
   row in state `intended`). No bytes have moved.
2. `land`: the provider stores the object. This is the provider acting, and
   it can happen any time while the record is `intended`.
3. `record`: the writer saw the provider's answer and marks the record
   `written`.
4. `append`: the chunk joins the upload. The statement compares the offset
   the client named with `uploaded_size` and advances it; two appends racing
   from one offset have one winner (`append_once`).

Cleanup walks the records, not the object store, and every object has a
record (`Inv.chunks`), so cleanup finds every object. A record still
`intended` after its writer vanished has an unknown outcome: the object may
or may not be there, and the request may still be in flight. Cleanup does not
guess. `timeout` moves the record to `lapsed` once the request can no longer
land; that is the one platform assumption of this module (see below). Only
then, or once the answer was recorded, may `clean` delete the object and
close the record. `chunks_can_clean` shows the path always exists.

## The completion claim is a renewable, fenced lease

`claim` moves the session to `completing` and gives its caller a claim
number. Materializing the canonical object can take a long time: every chunk
is read back and hashed.

* The holder renews (`renew`), naming its claim number.
* `finish` names the claim number and commits only if it is still current,
  in the statement that completes the session.
* When the lease has expired by some replica's clock, that replica may
  `takeover`: it gets the next claim number and resumes the work. The old
  holder's `renew` and `finish` are then refused (`stale_claim_refused`).
* When nobody resumes, `fail` ends the session after the expiry.

So a holder that keeps renewing is never failed mid-flight by a replica whose
clock agrees with its own (`renewed_blocks_fail`), and a holder that crashed
does not hold the session forever (`completing_can_complete`,
`can_terminate`). A claim that is taken once and never renewed fails every
push whose materialization outlasts it, with no fault and no clock skew
(`unrenewed_long_push_fails`, `unrenewed_run`).

Writing the canonical object (`materialize`) is not fenced and need not be:
the key is content-addressed and the writer verifies the digest, so a
superseded holder's write stores the same bytes. `Hub.Oci.Gc` records which
write the catalog step relies on.

## Quota

The session's reservation (`oci_quota_reservations`) is `reserved` from the
first step until the step that ends the session, and that step settles it:
`committed` when this session's bytes become the catalogued blob, `released`
when the blob already existed, or the session was cancelled or failed
(`Inv.quota_live`, `Inv.quota_settled`). A terminal session never changes
again (`terminal_final`), so the reservation is settled exactly once.
`Hub.Oci.Quota` is the organization-wide ledger.

## What backs each guard

Every guard is a predicate on the session row or on the chunk row the
statement writes; `guards_backed` lists them.

## Assumption

A request to the object store carries a deadline and cannot take effect after
it. `timeout` is that fact: it may be taken for a record only when its
request's deadline has passed by the provider's clock. The model has no other
clock assumption; every safety theorem holds for arbitrary readings.

## Theorems

* `Timing.standard_valid`: the deployed constants satisfy the inequalities.
* `check_sound`, `check_complete`, `trace_reaches`: the decision accepts
  exactly the allowed steps and a replay takes only steps of the protocol.
* `guards_backed`: every guard is backed.
* `Chunk.ok_intended`, `Chunk.ok_lapsed`, `Chunk.ok_written`,
  `Chunk.ok_appended`, `Chunk.ok_cleaned`, `ok_set`, `stageIs_iff`: each
  stage a step writes is consistent with its object.
* `Inv.initial`, `Inv.step`, `Inv.reach`: the invariant holds in every
  reachable state.
* `cleaned_leaves_nothing`: when every record is cleaned, no staging object
  remains.
* `terminal_final`: a terminal session never changes phase, offset, or
  reservation.
* `append_once`: two appends from one offset have one winner.
* `stale_claim_refused`: after a takeover the old holder's steps are refused.
* `renewed_blocks_fail`: after a renewal, no reading before the new expiry
  can fail or take over the session.
* `dirty_set_lt`, `dirty_pos`, `dirty_zero`: counting records not yet
  cleaned.
* `can_terminate`, `chunks_can_clean`, `completing_can_complete`: every
  session reaches a terminal phase, every staging object can be cleaned, and
  a completing session can complete.
* `unrenewed_long_push_fails`, `unrenewed_run`, `renewing_holder_finishes`:
  why the claim must be renewed.
-/

namespace Hub.Oci.Upload

/-! ## Timing -/

/-- The constants of the completion claim. -/
structure Timing where
  /-- How long a claim lasts from its last renewal. -/
  claimTtl : Nat
  /-- How often the holder renews. -/
  heartbeat : Nat
  deriving DecidableEq, Repr

/-- The inequalities the claim rests on. -/
structure Timing.Valid (tm : Timing) : Prop where
  /-- The holder renews at some positive interval. -/
  heartbeat_pos : 0 < tm.heartbeat
  /-- A holder that misses one renewal still renews before the claim ends. -/
  renew_in_time : 2 * tm.heartbeat ≤ tm.claimTtl

/-- The deployed claim: fifteen minutes, renewed every minute. -/
def Timing.standard : Timing :=
  { claimTtl := 900, heartbeat := 60 }

/-- The deployed constants satisfy the inequalities. -/
theorem Timing.standard_valid : Timing.standard.Valid :=
  ⟨by decide, by decide⟩

/-! ## State -/

/-- Where a session is (`oci_upload_sessions.state`). -/
inductive Phase where
  /-- Accepting chunks. -/
  | active
  /-- A holder is materializing the canonical object. -/
  | completing
  /-- The blob is catalogued. Terminal. -/
  | complete
  /-- The client gave up. Terminal. -/
  | cancelled
  /-- The session expired. Terminal. -/
  | failed
  deriving DecidableEq, Repr

/-- Whether a phase is terminal. -/
def Phase.terminal : Phase → Bool
  | .complete | .cancelled | .failed => true
  | .active | .completing => false

/-- Where one staging record is. -/
inductive Stage where
  /-- The key is recorded; the write may be in flight. -/
  | intended
  /-- The writer recorded the provider's answer: the object is there. -/
  | written
  /-- The chunk is part of the upload. -/
  | appended
  /-- The write's deadline passed with no answer recorded. The object may be
  there; no request for it can still arrive. -/
  | lapsed
  /-- Cleanup deleted the object and closed the record. -/
  | cleaned
  deriving DecidableEq, Repr

/-- One staging record and whether its object exists at the provider. -/
structure Chunk where
  /-- Where the record is. -/
  stage : Stage
  /-- Whether the staging object exists. This is the provider's state, not a
  column. -/
  stored : Bool
  deriving DecidableEq, Repr

/-- Where the session's quota reservation is. -/
inductive Quota where
  /-- Held against the organization's limit. -/
  | reserved
  /-- Became the charge of the catalogued blob. -/
  | committed
  /-- Given back. -/
  | released
  deriving DecidableEq, Repr

/-- One upload session. -/
structure State where
  /-- Where the session is. -/
  phase : Phase
  /-- Bytes appended so far: the offset the next chunk must name. -/
  uploaded : Nat
  /-- The staging records, by ordinal. -/
  chunks : List Chunk
  /-- The number of the current completion claim; zero before the first. -/
  claim : Nat
  /-- When the session, or its completion claim, runs out, on the clock of
  the actor that last set it. -/
  expires : Nat
  /-- When the current holder's materialization will be done, on its own
  clock. Not a column: it stands for how long the work takes. -/
  readyAt : Nat
  /-- Whether the canonical object has been written. -/
  canonical : Bool
  /-- The quota reservation. -/
  quota : Quota
  /-- Bytes reserved so far. -/
  reservedBytes : Nat
  deriving DecidableEq, Repr

/-- A session just begun, expiring at `expires`. -/
def State.initial (expires : Nat) : State :=
  { phase := .active, uploaded := 0, chunks := [], claim := 0, expires, readyAt := 0,
    canonical := false, quota := .reserved, reservedBytes := 0 }

/-- One step of the client, a replica, the provider, or a sweeper. -/
inductive Event where
  /-- A replica records the next staging key before writing to it. -/
  | intend
  /-- The provider stores the staging object of record `k`. -/
  | land (k : Nat)
  /-- The writer records the provider's answer for record `k`. -/
  | record (k : Nat)
  /-- The deadline of record `k`'s write passes with no answer recorded. -/
  | timeout (k : Nat)
  /-- Record `k` joins the upload at `offset`, adding `size` bytes. -/
  | append (k offset size : Nat)
  /-- A replica takes the completion claim; its work will take `work`
  seconds. -/
  | claim (now work : Nat)
  /-- The holder renews, naming its claim number. -/
  | renew (claim now : Nat)
  /-- A replica resumes a completing session whose claim has expired by its
  clock. -/
  | takeover (now work : Nat)
  /-- A holder, current or superseded, writes the canonical object. -/
  | materialize
  /-- The holder completes the session, naming its claim number.
  `deduplicated` says the blob already existed. -/
  | finish (claim now : Nat) (deduplicated : Bool)
  /-- The client cancels. -/
  | cancel
  /-- A sweeper fails an expired session. -/
  | fail (now : Nat)
  /-- Cleanup deletes the staging object of record `k`. -/
  | clean (k : Nat)
  /-- A replica dies. Nothing durable changes. -/
  | crash
  deriving DecidableEq, Repr

/-! ## Guards and effects -/

/-- Whether record `k` exists and its stage passes a test. -/
def stageIs (s : State) (k : Nat) (test : Chunk → Bool) : Bool :=
  match s.chunks[k]? with
  | some c => test c
  | none => false

/-- Whether a step may happen.

* `intend`: the session is active.
* `land`, `timeout`: the record is `intended`.
* `record`: the record is `intended` and its object is there.
* `append`: the session is active, the offset named is the current one, the
  chunk is not empty, and the record is `written`.
* `claim`: the session is active.
* `renew`: the session is completing and the claim number is current.
* `takeover`: the session is completing and its claim has expired by the
  caller's clock.
* `materialize`: some holder has existed.
* `finish`: the session is completing, the claim number is current, the work
  is done, and the canonical object is written.
* `cancel`: the session is active.
* `fail`: the session is not terminal and has expired by the caller's clock.
* `clean`: the session is terminal and the record's outcome is known: it is
  `written`, `appended`, or `lapsed`.
* `crash`: always. -/
def guard (s : State) : Event → Bool
  | .intend => s.phase == .active
  | .land k => stageIs s k fun c => c.stage == .intended
  | .record k => stageIs s k fun c => c.stage == .intended && c.stored
  | .timeout k => stageIs s k fun c => c.stage == .intended
  | .append k offset size =>
    s.phase == .active && offset == s.uploaded && decide (0 < size) &&
      stageIs s k fun c => c.stage == .written
  | .claim _ _ => s.phase == .active
  | .renew claim _ => s.phase == .completing && claim == s.claim
  | .takeover now _ => s.phase == .completing && decide (s.expires ≤ now)
  | .materialize => decide (0 < s.claim)
  | .finish claim now _ =>
    s.phase == .completing && claim == s.claim && decide (s.readyAt ≤ now) && s.canonical
  | .cancel => s.phase == .active
  | .fail now => !s.phase.terminal && decide (s.expires ≤ now)
  | .clean k =>
    s.phase.terminal &&
      stageIs s k fun c => c.stage == .written || c.stage == .appended || c.stage == .lapsed
  | .crash => true

/-- A step may happen when its guard holds. -/
def Allowed (s : State) (e : Event) : Prop :=
  guard s e = true

/-- Whether a step is allowed is decided by evaluating its guard. -/
instance (s : State) (e : Event) : Decidable (Allowed s e) := by
  unfold Allowed; infer_instance

/-- The session with record `k` replaced. -/
def State.setChunk (s : State) (k : Nat) (c : Chunk) : State :=
  { s with chunks := s.chunks.set k c }

/-- What a step does. -/
def apply (tm : Timing) (s : State) : Event → State
  | .intend => { s with chunks := s.chunks ++ [⟨.intended, false⟩] }
  | .land k => s.setChunk k ⟨.intended, true⟩
  | .record k => s.setChunk k ⟨.written, true⟩
  | .timeout k =>
    match s.chunks[k]? with
    | some c => s.setChunk k ⟨.lapsed, c.stored⟩
    | none => s
  | .append k _ size =>
    { s.setChunk k ⟨.appended, true⟩ with
      uploaded := s.uploaded + size, reservedBytes := s.reservedBytes + size }
  | .claim now work =>
    { s with
      phase := .completing, claim := s.claim + 1, expires := now + tm.claimTtl
      readyAt := now + work }
  | .renew _ now => { s with expires := now + tm.claimTtl }
  | .takeover now work =>
    { s with claim := s.claim + 1, expires := now + tm.claimTtl, readyAt := now + work }
  | .materialize => { s with canonical := true }
  | .finish _ _ deduplicated =>
    { s with phase := .complete, quota := if deduplicated then .released else .committed }
  | .cancel => { s with phase := .cancelled, quota := .released }
  | .fail _ => { s with phase := .failed, quota := .released }
  | .clean k => s.setChunk k ⟨.cleaned, false⟩
  | .crash => s

/-- One step of the session. -/
def Step (tm : Timing) (s t : State) : Prop :=
  ∃ e, Allowed s e ∧ t = apply tm s e

/-! ## Deciding steps -/

/-- Why a step is refused. -/
inductive Refusal where
  /-- The session is not active. -/
  | notActive
  /-- The session is not completing. -/
  | notCompleting
  /-- The session is not terminal. -/
  | notTerminal
  /-- The session is already terminal. -/
  | alreadyTerminal
  /-- There is no staging record at this ordinal. -/
  | noSuchChunk
  /-- The record is not `intended`. -/
  | notIntended
  /-- Record: the object has not landed. -/
  | notStored
  /-- Append: the offset named is not the current offset. Another append
  won. -/
  | offsetMismatch
  /-- Append: the chunk is empty. -/
  | emptyChunk
  /-- Append: the record is not `written`. -/
  | notWritten
  /-- Renew or finish: the claim number is not current. The caller was taken
  over. -/
  | superseded
  /-- Takeover or fail: the session has not expired by this clock. -/
  | notExpired
  /-- Finish: the materialization is not done. -/
  | notReady
  /-- Finish: the canonical object is not written. -/
  | notMaterialized
  /-- Materialize: no holder has existed. -/
  | noHolder
  /-- Clean: the record's write may still be in flight. Wait for its answer
  or its deadline. -/
  | outcomeUnknown
  /-- Clean: the record is already cleaned. -/
  | alreadyCleaned
  deriving DecidableEq, Repr

/-- The reason a refused step is refused: the first condition that fails. -/
def reason (s : State) : Event → Refusal
  | .intend => .notActive
  | .land k | .timeout k =>
    match s.chunks[k]? with
    | none => .noSuchChunk
    | some _ => .notIntended
  | .record k =>
    match s.chunks[k]? with
    | none => .noSuchChunk
    | some c => if c.stage == .intended then .notStored else .notIntended
  | .append k offset size =>
    if s.phase != .active then .notActive
    else if offset != s.uploaded then .offsetMismatch
    else if size = 0 then .emptyChunk
    else
      match s.chunks[k]? with
      | none => .noSuchChunk
      | some _ => .notWritten
  | .claim _ _ => .notActive
  | .renew _ _ => if s.phase != .completing then .notCompleting else .superseded
  | .takeover _ _ => if s.phase != .completing then .notCompleting else .notExpired
  | .materialize => .noHolder
  | .finish claim now _ =>
    if s.phase != .completing then .notCompleting
    else if claim != s.claim then .superseded
    else if now < s.readyAt then .notReady
    else .notMaterialized
  | .cancel => .notActive
  | .fail _ => if s.phase.terminal then .alreadyTerminal else .notExpired
  | .clean k =>
    if !s.phase.terminal then .notTerminal
    else
      match s.chunks[k]? with
      | none => .noSuchChunk
      | some c => if c.stage == .cleaned then .alreadyCleaned else .outcomeUnknown
  | .crash => .notActive

/-- Decides whether a step is allowed, and says why not. -/
def check (s : State) (e : Event) : Except Refusal Unit :=
  if guard s e then .ok () else .error (reason s e)

/-- A step the check accepts is allowed. -/
theorem check_sound {s : State} {e : Event} (accepted : check s e = .ok ()) : Allowed s e := by
  unfold check at accepted
  split at accepted
  · assumption
  · cases accepted

/-- An allowed step is accepted. -/
theorem check_complete {s : State} {e : Event} (allowed : Allowed s e) : check s e = .ok () := by
  unfold Allowed at allowed
  simp [check, allowed]

/-- Replays steps from a state, recording for each whether it was accepted. A
refused step changes nothing and the replay continues. -/
def trace (tm : Timing) (s : State) : List Event → List (Except Refusal Unit) × State
  | [] => ([], s)
  | e :: rest =>
    match check s e with
    | .ok () => (.ok () :: (trace tm (apply tm s e) rest).1, (trace tm (apply tm s e) rest).2)
    | .error why => (.error why :: (trace tm s rest).1, (trace tm s rest).2)

/-- A trace takes only steps of the protocol. -/
theorem trace_reaches (tm : Timing) :
    ∀ (events : List Event) (s : State), Star (Step tm) s (trace tm s events).2
  | [], s => .refl s
  | e :: rest, s => by
    simp only [trace]
    split
    · next accepted => exact Star.head ⟨e, check_sound accepted, rfl⟩ (trace_reaches tm rest _)
    · exact trace_reaches tm rest s

open Hub.Sql in
/-- Every guard of every transaction-shaped step, with what backs it. `land`
and `materialize` are provider effects. -/
def guards : List GuardDecl :=
  [ ⟨"intend", "the session is active", .compareAndSwap, "oci_upload_sessions.state"⟩,
    ⟨"intend", "the ordinal is new", .uniqueKey, "oci_upload_chunks(upload_id, ordinal)"⟩,
    ⟨"record", "the record is intended", .compareAndSwap, "oci_upload_chunks.state"⟩,
    ⟨"timeout", "the record is intended", .compareAndSwap, "oci_upload_chunks.state"⟩,
    ⟨"append", "the session is active at the offset named", .compareAndSwap,
      "oci_upload_sessions.state, uploaded_size, resource_version"⟩,
    ⟨"append", "the record is written", .compareAndSwap, "oci_upload_chunks.state"⟩,
    ⟨"claim", "the session is active", .compareAndSwap, "oci_upload_sessions.state"⟩,
    ⟨"renew", "the session is completing under this claim", .compareAndSwap,
      "oci_upload_sessions.state, completion_claim"⟩,
    ⟨"takeover", "the session is completing and expired", .compareAndSwap,
      "oci_upload_sessions.state, completion_claim, expires_at"⟩,
    ⟨"finish", "the session is completing under this claim", .compareAndSwap,
      "oci_upload_sessions.state, completion_claim"⟩,
    ⟨"cancel", "the session is active", .compareAndSwap, "oci_upload_sessions.state"⟩,
    ⟨"fail", "the session is not terminal and expired", .compareAndSwap,
      "oci_upload_sessions.state, expires_at"⟩,
    ⟨"clean", "the session is terminal", .stableFact, "a terminal session never changes"⟩,
    ⟨"clean", "the record's outcome is known", .compareAndSwap, "oci_upload_chunks.state"⟩ ]

/-- No guard of the upload session is an unprotected snapshot read. -/
theorem guards_backed : Hub.Sql.allBacked guards = true := by
  decide

/-! ## The invariant -/

/-- A record is consistent with its object: a cleaned record has no object,
and a record whose answer was recorded has one. -/
def Chunk.Ok (c : Chunk) : Prop :=
  (c.stage = .cleaned → c.stored = false) ∧
    (c.stage = .written ∨ c.stage = .appended → c.stored = true)

/-- What every reachable session satisfies. -/
structure Inv (s : State) : Prop where
  /-- Every record is consistent with its object. Since every object belongs
  to a record, cleanup that walks the records reaches every object. -/
  chunks : ∀ c ∈ s.chunks, c.Ok
  /-- A session that has not ended holds its reservation. -/
  quota_live : s.phase.terminal = false → s.quota = .reserved
  /-- A session that has ended has settled its reservation. -/
  quota_settled : s.phase.terminal = true → s.quota ≠ .reserved
  /-- A complete session has its canonical object. -/
  complete_canonical : s.phase = .complete → s.canonical = true

/-- A new session satisfies the invariant. -/
theorem Inv.initial (expires : Nat) : Inv (State.initial expires) :=
  ⟨(by intro c h; cases h), fun _ => rfl, (by intro h; cases h), (by intro h; cases h)⟩

variable {tm : Timing} {s : State}

/-- A record whose write may be in flight is consistent whether or not its
object has landed. -/
theorem Chunk.ok_intended (stored : Bool) : (⟨.intended, stored⟩ : Chunk).Ok := by
  simp [Chunk.Ok]

/-- A record whose write lapsed is consistent whether or not its object
landed. -/
theorem Chunk.ok_lapsed (stored : Bool) : (⟨.lapsed, stored⟩ : Chunk).Ok := by
  simp [Chunk.Ok]

/-- A written record with its object is consistent. -/
theorem Chunk.ok_written : (⟨.written, true⟩ : Chunk).Ok := by
  simp [Chunk.Ok]

/-- An appended record with its object is consistent. -/
theorem Chunk.ok_appended : (⟨.appended, true⟩ : Chunk).Ok := by
  simp [Chunk.Ok]

/-- A cleaned record with no object is consistent. -/
theorem Chunk.ok_cleaned : (⟨.cleaned, false⟩ : Chunk).Ok := by
  simp [Chunk.Ok]

/-- Replacing one record by a consistent one keeps every record consistent. -/
theorem ok_set (h : ∀ c ∈ s.chunks, c.Ok) (k : Nat) {new : Chunk} (ok : new.Ok) :
    ∀ c ∈ (s.setChunk k new).chunks, c.Ok := by
  intro c hc
  rcases List.mem_or_eq_of_mem_set hc with old | rfl
  · exact h c old
  · exact ok

/-- What the guard on record `k` establishes. -/
theorem stageIs_iff {k : Nat} {test : Chunk → Bool} :
    stageIs s k test = true ↔ ∃ c, s.chunks[k]? = some c ∧ test c = true := by
  unfold stageIs
  cases s.chunks[k]? <;> simp

/-- Every step preserves the invariant. -/
theorem Inv.step {t : State} (inv : Inv s) (step : Step tm s t) : Inv t := by
  obtain ⟨e, ok, rfl⟩ := step
  -- A step that changes only records, and leaves them consistent.
  have records : ∀ (k : Nat) (new : Chunk), new.Ok → Inv (s.setChunk k new) := fun k new good =>
    ⟨ok_set inv.chunks k good, inv.quota_live, inv.quota_settled, inv.complete_canonical⟩
  cases e with
  | intend =>
    refine ⟨?_, inv.quota_live, inv.quota_settled, inv.complete_canonical⟩
    intro c hc
    rcases List.mem_append.mp hc with old | new
    · exact inv.chunks c old
    · rw [List.mem_singleton.mp new]
      exact Chunk.ok_intended false
  | land k => exact records k _ (Chunk.ok_intended true)
  | record k => exact records k _ Chunk.ok_written
  | timeout k =>
    simp only [apply]
    split
    · exact records k _ (Chunk.ok_lapsed _)
    · exact inv
  | append k offset size =>
    exact ⟨ok_set inv.chunks k Chunk.ok_appended, inv.quota_live, inv.quota_settled,
      inv.complete_canonical⟩
  | claim now work =>
    simp only [Allowed, guard, beq_iff_eq] at ok
    refine ⟨inv.chunks, fun _ => inv.quota_live (by rw [ok]; rfl), ?_, ?_⟩
    · intro h
      cases h
    · intro h
      cases h
  | renew claim now => exact ⟨inv.chunks, inv.quota_live, inv.quota_settled, inv.complete_canonical⟩
  | takeover now work =>
    exact ⟨inv.chunks, inv.quota_live, inv.quota_settled, inv.complete_canonical⟩
  | materialize => exact ⟨inv.chunks, inv.quota_live, inv.quota_settled, fun _ => rfl⟩
  | finish claim now deduplicated =>
    simp only [Allowed, guard, Bool.and_eq_true] at ok
    refine ⟨inv.chunks, ?_, ?_, fun _ => ok.2⟩
    · intro h
      cases h
    · intro _
      cases deduplicated <;> simp [apply]
  | cancel =>
    refine ⟨inv.chunks, ?_, ?_, ?_⟩
    · intro h
      cases h
    · intro _ h
      cases h
    · intro h
      cases h
  | fail now =>
    refine ⟨inv.chunks, ?_, ?_, ?_⟩
    · intro h
      cases h
    · intro _ h
      cases h
    · intro h
      cases h
  | clean k => exact records k _ Chunk.ok_cleaned
  | crash => exact inv

/-- The invariant holds in every state reachable from one that satisfies
it. -/
theorem Inv.reach {t : State} (run : Star (Step tm) s t) (inv : Inv s) : Inv t :=
  Star.invariant (inv := Inv) (fun _ _ i st => Inv.step i st) run inv

/-! ## Safety -/

/-- **No orphan staging object.** When every record is cleaned, no staging
object remains. -/
theorem cleaned_leaves_nothing (inv : Inv s) (all : ∀ c ∈ s.chunks, c.stage = .cleaned) :
    ∀ c ∈ s.chunks, c.stored = false :=
  fun c hc => (inv.chunks c hc).1 (all c hc)

/-- A terminal session never changes phase, offset, or reservation. Its
reservation was settled by the step that ended it, and is settled once. -/
theorem terminal_final {t : State} (step : Step tm s t) (done : s.phase.terminal = true) :
    t.phase = s.phase ∧ t.uploaded = s.uploaded ∧ t.quota = s.quota := by
  obtain ⟨e, ok, rfl⟩ := step
  cases e <;> simp only [Allowed, guard, Bool.and_eq_true, beq_iff_eq] at ok <;>
    first
    | exact ⟨rfl, rfl, rfl⟩
    | (simp only [apply]; split <;> exact ⟨rfl, rfl, rfl⟩)
    | (exfalso
       first
       | (rw [ok] at done; cases done)
       | (rw [ok.1] at done; cases done)
       | (rw [ok.1.1] at done; cases done)
       | (rw [ok.1.1.1] at done; cases done)
       | (simp [done] at ok))

/-- **The offset is compared and advanced.** Once an append commits at an
offset, every append naming that offset is refused: of two racing from one
offset, one wins. -/
theorem append_once {k offset size : Nat} (ok : Allowed s (.append k offset size))
    (k' size' : Nat) :
    ¬ Allowed (apply tm s (.append k offset size)) (.append k' offset size') := by
  simp only [Allowed, guard, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at ok
  intro again
  simp only [Allowed, guard, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at again
  have moved : offset = s.uploaded + size := again.1.1.2
  have here : offset = s.uploaded := ok.1.1.2
  have := ok.1.2
  omega

/-- **A superseded holder is fenced.** After a takeover, a renewal or a
finish that names the old claim number is refused. -/
theorem stale_claim_refused {now work : Nat} (later : Nat) (deduplicated : Bool) :
    ¬ Allowed (apply tm s (.takeover now work)) (.renew s.claim later) ∧
      ¬ Allowed (apply tm s (.takeover now work)) (.finish s.claim later deduplicated) := by
  constructor <;> simp [Allowed, guard, apply]

/-- **A renewing holder is not failed.** After a renewal at the holder's
reading `now`, no reading before `now + claimTtl` can fail the session or
take it over. A replica whose clock agrees with the holder's cannot interrupt
a holder that renews on schedule. -/
theorem renewed_blocks_fail {claim now later work : Nat} (before : later < now + tm.claimTtl) :
    ¬ Allowed (apply tm s (.renew claim now)) (.fail later) ∧
      ¬ Allowed (apply tm s (.renew claim now)) (.takeover later work) := by
  constructor
  · intro h
    simp [Allowed, guard, apply] at h
    exact absurd (of_decide_eq_true h.2) (by omega)
  · intro h
    simp [Allowed, guard, apply] at h
    exact absurd (of_decide_eq_true h.2) (by omega)

/-! ## Exits -/

/-- How many records are not yet cleaned. -/
def dirty : List Chunk → Nat
  | [] => 0
  | c :: rest => (if c.stage = .cleaned then 0 else 1) + dirty rest

/-- Cleaning a record that is not cleaned leaves fewer to clean. -/
theorem dirty_set_lt :
    ∀ (chunks : List Chunk) (k : Nat) (c : Chunk), chunks[k]? = some c → c.stage ≠ .cleaned →
      dirty (chunks.set k ⟨.cleaned, false⟩) < dirty chunks
  | [], _, _, found, _ => by simp at found
  | b :: rest, 0, c, found, live => by
    simp only [List.getElem?_cons_zero, Option.some.injEq] at found
    subst found
    simp [dirty, live]
  | b :: rest, k + 1, c, found, live => by
    simp only [List.getElem?_cons_succ] at found
    have := dirty_set_lt rest k c found live
    simp only [List.set_cons_succ, dirty]
    omega

/-- With a record not yet cleaned, some ordinal holds one. -/
theorem dirty_pos :
    ∀ (chunks : List Chunk), 0 < dirty chunks →
      ∃ (k : Nat) (c : Chunk), chunks[k]? = some c ∧ c.stage ≠ .cleaned
  | [], pos => by simp [dirty] at pos
  | c :: rest, pos => by
    by_cases done : c.stage = .cleaned
    · simp only [dirty, done, ite_true, Nat.zero_add] at pos
      obtain ⟨k, b, found, live⟩ := dirty_pos rest pos
      exact ⟨k + 1, b, by rw [List.getElem?_cons_succ]; exact found, live⟩
    · exact ⟨0, c, rfl, done⟩

/-- With no record left to clean, every record is cleaned. -/
theorem dirty_zero :
    ∀ (chunks : List Chunk), dirty chunks = 0 → ∀ c ∈ chunks, c.stage = .cleaned
  | [], _ => by intro c h; cases h
  | b :: rest, zero => by
    by_cases done : b.stage = .cleaned
    · simp only [dirty, done, ite_true, Nat.zero_add] at zero
      intro c hc
      rcases List.mem_cons.mp hc with rfl | old
      · exact done
      · exact dirty_zero rest zero c old
    · simp [dirty, done] at zero

/-- **Every session ends.** A session that is not terminal can reach a
terminal phase: a sweeper whose clock has reached the expiry fails it. -/
theorem can_terminate (live : s.phase.terminal = false) :
    CanReach (Step tm) (fun t => t.phase.terminal = true ∧ t.quota ≠ .reserved) s :=
  CanReach.after ⟨.fail s.expires, by simp [Allowed, guard, live], rfl⟩
    (CanReach.now ⟨rfl, by simp [apply]⟩)

/-- **Every staging object can be cleaned.** From a terminal session some
continuation cleans every record: a record whose write is unresolved first
reaches its deadline, and then every record is cleaned. The phase and the
reservation are as they were. -/
theorem chunks_can_clean :
    ∀ (n : Nat) (s : State), s.phase.terminal = true → dirty s.chunks = n →
      CanReach (Step tm)
        (fun t => (∀ c ∈ t.chunks, c.stage = .cleaned) ∧ t.phase = s.phase ∧
          t.quota = s.quota) s := by
  intro n
  induction n using Nat.strongRecOn with
  | _ n ih =>
    intro s done count
    by_cases zero : n = 0
    · exact CanReach.now ⟨dirty_zero s.chunks (count.trans zero), rfl, rfl⟩
    · obtain ⟨k, c, found, live⟩ := dirty_pos s.chunks (by omega)
      -- Reach a state where record `k` has a known outcome, with nothing
      -- else changed that matters.
      have known : ∃ u b, Star (Step tm) s u ∧ u.chunks[k]? = some b ∧ b.stage ≠ .cleaned ∧
          b.stage ≠ .intended ∧ u.phase = s.phase ∧ u.quota = s.quota ∧
          dirty u.chunks = dirty s.chunks := by
        by_cases waiting : c.stage = .intended
        · have len : k < s.chunks.length := (List.getElem?_eq_some_iff.mp found).1
          have eq : apply tm s (.timeout k) = s.setChunk k ⟨.lapsed, c.stored⟩ := by
            simp only [apply, found]
          refine ⟨s.setChunk k ⟨.lapsed, c.stored⟩, ⟨.lapsed, c.stored⟩,
            .single ⟨.timeout k, by simp [Allowed, guard, stageIs, found, waiting], eq.symm⟩,
            by simp [State.setChunk, len], by simp, by simp, rfl, rfl, ?_⟩
          have step : ∀ (chunks : List Chunk) (k : Nat) (c : Chunk), chunks[k]? = some c →
              c.stage ≠ .cleaned → dirty (chunks.set k ⟨.lapsed, c.stored⟩) = dirty chunks := by
            intro chunks
            induction chunks with
            | nil => intro k c h; simp at h
            | cons b rest ih =>
              intro k c h live
              cases k with
              | zero =>
                simp only [List.getElem?_cons_zero, Option.some.injEq] at h
                subst h
                simp [dirty, live]
              | succ j =>
                simp only [List.getElem?_cons_succ] at h
                simp only [List.set_cons_succ, dirty, ih j c h live]
          exact step s.chunks k c found live
        · exact ⟨s, c, .refl s, found, live, waiting, rfl, rfl, rfl⟩
      obtain ⟨u, b, reach, hb, live', settled, phase, quota, same⟩ := known
      have done' : u.phase.terminal = true := by rw [phase]; exact done
      have ok : Allowed u (.clean k) := by
        have : (b.stage == .written || b.stage == .appended || b.stage == .lapsed) = true := by
          cases hs : b.stage <;> simp_all
        simp [Allowed, guard, done', stageIs, hb, this]
      have fewer : dirty (apply tm u (.clean k)).chunks < n := by
        rw [← count, ← same]
        exact dirty_set_lt u.chunks k b hb live'
      obtain ⟨t, more, all, phase', quota'⟩ :=
        ih _ fewer (apply tm u (.clean k)) done' rfl
      exact ⟨t, reach.trans (Star.head ⟨.clean k, ok, rfl⟩ more), all, phase'.trans phase,
        quota'.trans quota⟩

/-- **A completing session can complete,** whoever held it and whatever
became of them: a replica whose clock has reached the expiry takes over,
writes the canonical object, and finishes under its own claim number. -/
theorem completing_can_complete (completing : s.phase = .completing) :
    CanReach (Step tm) (fun t => t.phase = .complete ∧ t.quota = .committed) s := by
  refine CanReach.after
    ⟨.takeover s.expires 0, by simp [Allowed, guard, completing], rfl⟩ ?_
  refine CanReach.after ⟨.materialize, by simp [Allowed, guard, apply], rfl⟩ ?_
  refine CanReach.after
    ⟨.finish (s.claim + 1) s.expires false, by simp [Allowed, guard, apply, completing], rfl⟩
    (CanReach.now ⟨rfl, rfl⟩)

/-! ## Why the claim must be renewed -/

/-- **A claim that is never renewed fails every long push.** In a completing
session whose claim ends before the holder's work does, every reading at
which the holder could finish is a reading at which a sweeper may fail the
session first. No fault and no clock skew is involved: the two readings are
the same. -/
theorem unrenewed_long_push_fails (completing : s.phase = .completing)
    (long : s.expires < s.readyAt) {now : Nat} {deduplicated : Bool}
    (ready : Allowed s (.finish s.claim now deduplicated)) : Allowed s (.fail now) := by
  simp only [Allowed, guard, Bool.and_eq_true, decide_eq_true_eq] at ready
  have := ready.1.2
  simp only [Allowed, guard, completing, Phase.terminal, Bool.not_false, Bool.true_and,
    decide_eq_true_eq]
  omega

/-- The run without a renewal: a holder claims at reading 0 work that takes
1000 seconds, writes the canonical object, and at reading 1000, when it could
finish, a sweeper fails the session. The object is written, the session is
failed, and its quota is released. -/
theorem unrenewed_run :
    (trace Timing.standard (State.initial 3600)
      [.claim 0 1000, .materialize, .fail 1000, .finish 1 1000 false]).1.map (·.toBool) =
        [true, true, true, false] ∧
    (trace Timing.standard (State.initial 3600)
      [.claim 0 1000, .materialize, .fail 1000, .finish 1 1000 false]).2 =
        { phase := .failed, uploaded := 0, chunks := [], claim := 1, expires := 900,
          readyAt := 1000, canonical := true, quota := .released, reservedBytes := 0 } := by
  decide

/-- With renewal the same push finishes: after the holder renews at the
reading at which its work is done, it may finish at that reading and no
sweeper may fail it. -/
theorem renewing_holder_finishes (valid : tm.Valid) (completing : s.phase = .completing)
    (written : s.canonical = true) {now : Nat} (ready : s.readyAt ≤ now) (deduplicated : Bool) :
    Allowed s (.renew s.claim now) ∧
      Allowed (apply tm s (.renew s.claim now)) (.finish s.claim now deduplicated) ∧
      ¬ Allowed (apply tm s (.renew s.claim now)) (.fail now) := by
  have ok : Allowed s (.renew s.claim now) := by simp [Allowed, guard, completing]
  refine ⟨ok, by simp [Allowed, guard, apply, completing, written, ready], ?_⟩
  have pos : 0 < tm.claimTtl := by
    have := valid.heartbeat_pos
    have := valid.renew_in_time
    omega
  exact (renewed_blocks_fail (s := s) (claim := s.claim) (work := 0) (by omega)).1

end Hub.Oci.Upload
