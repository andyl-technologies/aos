import Hub.Cache.Check
import Hub.Sql.Guard

/-!
# Multipart uploads

A large cache object is uploaded in parts. The provider holds the parts in a
**multipart session** (the provider's "upload") from the moment the session
is created until it is completed, when the parts become one object, or
aborted, when they are discarded. A session is a resource that costs bytes
and that only the Hub can end, so it has to be journaled and accounted like
everything else the cache stores.

This module specifies the multipart upload as a **ticket shape** layered
over `Hub.Cache.Protocol`. The write ticket is the pipeline's own ticket:
it reserves the quota, fences the key against deletion, and is covered by an
inventory exactly as a single-request upload is. What the layer adds is the
**upload row** that records where the provider session stands, the provider's
sessions themselves, the two requests whose outcome can be unknown (create
and complete), and the record of a session that was given up.

## The row

```text
 begin --> creating --created--> ready --completeSend--> completing --completed--> completed
              |                    |                         |
              +--------------------+-------abortSend---------+
                                   v
                               aborting --abortConfirm--> aborted
                                   |                         ^
                                   +--giveUp--> leaked --leakSettle
```

* **`begin`** is the pipeline's `ticketBegin` and the insert of the upload
  row in one transaction. The create request is dispatched afterwards.
* **`createLand`** is the provider creating the session. The Hub sends one
  create request per row and never re-sends it; a lost reply is not retried,
  it is settled by abort. `createOpen` says a copy of that request may still
  land. It is cleared when the reply is recorded (`created`) or when the
  request can no longer land (`createClose`).
* **`partIssue`** declares a part: its number, the digest of its content,
  and its size. The Hub signs a part URL bound to all three. The declared
  sizes never exceed the ticket's declared size, which is the quota
  reservation, so the reservation covers every byte the session can hold.
  **`partLand`** is the provider storing a part; it accepts only a declared
  part with the declared digest, and a part re-sent under the same number
  replaces the earlier one.
* **`completeSend`** freezes the declared list and dispatches the complete
  request. **`completeLand`** is the provider completing: the session must
  exist and hold exactly the declared parts; the object appears under the
  ticket (the pipeline's `upload`) and the session is gone, atomically.
  **`completed`** is the Hub recording that it observed the object and no
  session. A lost reply needs nothing else: the retried observation finds
  the same object.
* **`abortSend`** moves the row to `aborting` from any unfinished phase.
  **`abortLand`** is an abort request arriving: every session of the ticket
  is discarded. **`abortConfirm`** records that the Hub observed no session,
  and it is accepted only once the create request can no longer land, so no
  session can appear afterwards.
* **`giveUp`** is for a provider that will not confirm the abort. In one
  transaction it holds the reservation's size against the quota (the
  pipeline's `hold`), releases the ticket (the pipeline's `ticketRecover`,
  so the ticket must have expired), marks the row `leaked`, and writes a
  **part-leak record** for the same size. It is accepted only when neither
  the create nor the complete request can still land, so nothing can be
  written under the released ticket, and only when the quota has room for
  the held bytes. **`leakSettle`** consumes the record once the session is
  observed gone and returns its bytes (the pipeline's `unhold`).

## The rules that make it safe

* **A multipart ticket is not released while its session may exist.** The
  pipeline's `ticketComplete`, `ticketRecover`, and `ticketAbort` are refused
  for a ticket whose upload row is not settled (`completed`, `aborted`, or
  `leaked`). An expired ticket whose parts are still at the provider stays
  active, with its reservation, until the session is confirmed gone or its
  bytes are on a part-leak record
  (`Hub.Cache.Multipart.Counterexample.expired_release_strands_parts`).
* **Bytes arrive under a multipart ticket only by completion.** The
  pipeline's plain `upload` is refused for a ticket with an upload row.
* **A ticket identity is not reused while its upload row exists.**
* **Part-leak bytes count against the quota.** They are the pipeline's
  held bytes, which every admission's quota check includes. Held bytes
  change only by `giveUp` and `leakSettle`: the pipeline's `hold` and
  `unhold` are refused as steps of their own.

## What backs each guard

Each transition of the Hub is one transaction on the upload row, taken with
a compare-and-swap on the row's phase; `guards` lists them. The steps of the
provider (`createLand`, `partLand`, `completeLand`, `abortLand`) are not
transactions of the Hub: they are the environment, and their guards are
platform facts.

## Assumptions

* **A dispatched request lands at most once, and not later than its
  signature's expiry on the provider's clock.** The create and complete
  requests are signed to expire one request lifetime after they are
  dispatched, and the row records that reading. `createClose` and
  `completeClose` carry the closer's clock reading and are refused until it
  is past the recorded expiry by the clock-skew bound, so by then the
  provider's clock is past the expiry too. The Hub does not re-send either
  request under a new signature.
* **The provider's listing of sessions under a key is strongly
  consistent.** `abortConfirm`, `completed`, and `leakSettle` record "no
  session" only when there is none.
* **The provider checks a part against the digest its URL was signed
  with**, and completes a session only with the exact part list the request
  names.
* **Completion is atomic at the provider**: the object appears and the
  session disappears together.

## Theorems

* `firstFailing_none`: the first failing guard is absent exactly when every
  guard holds.
* `check_sound`, `check_complete`: the executable check decides the guard.
* `replayFrom_reaches`, `replay_reaches`, `trace_reaches`: a replay takes
  only steps of the protocol.
* `Timing.standard_valid`: the deployed lifetimes satisfy the inequalities.
* `guards_backed`: every guard of every transaction is backed.
* `findRow_some`, `mem_setRow`, `findRow_setRow`: looking a row up and
  rewriting it.
-/

namespace Hub.Cache.Multipart

variable [Placements]

/-! ## Rows -/

/-- One declared part of an upload. -/
structure Part where
  /-- The part's position in the object. -/
  number : Nat
  /-- The digest of the part's content, which its signed URL is bound to. -/
  digest : Nat
  /-- The part's length in bytes. -/
  size : Nat
  deriving DecidableEq, Repr

/-- The bytes of a list of parts. -/
def partBytes (parts : List Part) : Nat :=
  (parts.map (·.size)).sum

/-- Where an upload row is in its life. -/
inductive Phase where
  /-- The create request was dispatched and its reply is not recorded. -/
  | creating
  /-- The provider session is recorded; parts may be declared. -/
  | ready
  /-- The complete request was dispatched. -/
  | completing
  /-- The upload is being aborted. -/
  | aborting
  /-- The object was observed and no session remains. -/
  | completed
  /-- No session remains and none can appear. -/
  | aborted
  /-- The abort was given up; a part-leak record carries the bytes. -/
  | leaked
  deriving DecidableEq, Repr

/-- Whether the upload still needs its ticket: a session may exist or may
yet be created or completed. -/
def Phase.held : Phase → Bool
  | .creating | .ready | .completing | .aborting => true
  | _ => false

/-- Whether the upload no longer needs its ticket. -/
def Phase.settled (p : Phase) : Bool := !p.held

/-- The durable record of one multipart upload: one row per write ticket. -/
structure Upload where
  /-- The write ticket the upload runs under. -/
  ticket : Nat
  /-- The location being written. -/
  loc : Loc
  /-- The ticket's declared size: the reservation. -/
  size : Nat
  /-- After this reading, on the clock that began the upload, no part is
  declared and no completion is sent. -/
  expires : Nat
  /-- The reading at which the create request's signature expires. -/
  createUntil : Nat
  /-- The reading at which the complete request's signature expires; zero
  until one is dispatched. -/
  completeUntil : Nat
  /-- Where the row is in its life. -/
  phase : Phase
  /-- Whether a copy of the create request may still land. -/
  createOpen : Bool
  /-- Whether a copy of the complete request may still land. -/
  completeOpen : Bool
  /-- The parts declared so far. -/
  parts : List Part
  deriving DecidableEq, Repr

/-- A multipart session at the provider: the parts stored for one ticket. -/
structure Session where
  /-- The ticket whose create request made the session. -/
  ticket : Nat
  /-- The parts the provider holds. -/
  parts : List Part
  deriving DecidableEq, Repr

/-- The record of a session whose abort was given up. -/
structure PartLeak where
  /-- The ticket the session belonged to. -/
  ticket : Nat
  /-- The location the session writes to. -/
  loc : Loc
  /-- The bytes the session may hold: the upload's reservation. -/
  bytes : Nat
  deriving DecidableEq, Repr

/-- The bytes on part-leak records. -/
def leakBytes (leaks : List PartLeak) : Nat :=
  (leaks.map (·.bytes)).sum

/-- A cache with multipart uploads. -/
structure State where
  /-- The pipeline: tickets, quota, store, catalog, collection. -/
  cache : Hub.Cache.State
  /-- The upload rows. -/
  uploads : List Upload
  /-- The provider's sessions. -/
  sessions : List Session
  /-- The tickets whose create request is in flight and has not landed. -/
  creates : List Nat
  /-- The tickets whose complete request is in flight and has not landed. -/
  completes : List Nat
  /-- The part-leak records. -/
  leaks : List PartLeak

/-- An empty cache. -/
def State.initial : State :=
  { cache := Hub.Cache.State.initial, uploads := [], sessions := [], creates := [],
    completes := [], leaks := [] }

/-- The upload row of a ticket. -/
def findRow (uploads : List Upload) (id : Nat) : Option Upload :=
  uploads.find? fun u => decide (u.ticket = id)

/-- The rows with one ticket's row rewritten. -/
def setRow (uploads : List Upload) (id : Nat) (f : Upload → Upload) : List Upload :=
  uploads.map fun u => if u.ticket = id then f u else u

/-- The provider's session of a ticket. -/
def findSession (sessions : List Session) (id : Nat) : Option Session :=
  sessions.find? fun x => decide (x.ticket = id)

/-- Whether the provider has a session of a ticket. -/
def hasSession (sessions : List Session) (id : Nat) : Bool :=
  sessions.any fun x => decide (x.ticket = id)

/-- Whether a test holds of a ticket's upload row; false when there is no
row. -/
def rowIs (uploads : List Upload) (id : Nat) (test : Upload → Bool) : Bool :=
  match findRow uploads id with
  | some u => test u
  | none => false

/-! ## Constants and rules -/

/-- The lifetimes of a multipart upload, in seconds. -/
structure Timing where
  /-- How long after it begins an upload may still declare parts and send
  its completion. -/
  uploadLifetime : Nat
  /-- How long a signed part URL, create request, or complete request is
  valid at the provider. -/
  requestLifetime : Nat
  deriving DecidableEq, Repr

/-- The inequalities the protocol rests on. -/
structure Timing.Valid (mt : Timing) : Prop where
  /-- A signed request is valid for some positive time. -/
  request_pos : 0 < mt.requestLifetime
  /-- A request signed on the upload's last second is the last thing that
  can land: requests are no longer-lived than the upload. -/
  request_within : mt.requestLifetime ≤ mt.uploadLifetime

/-- The deployed lifetimes: an upload lasts a day, a signed request an
hour. -/
def Timing.standard : Timing :=
  { uploadLifetime := 86400, requestLifetime := 3600 }

omit [Placements] in
/-- The deployed lifetimes satisfy the inequalities. -/
theorem Timing.standard_valid : Timing.standard.Valid :=
  ⟨by decide, by decide⟩

/-- Which rules are in force. `Rules.strict` is the specification; the
others exist so a counterexample can show what each rule prevents. -/
structure Rules where
  /-- A multipart ticket is released only when its upload row is settled. -/
  holdUntilSettled : Bool
  /-- The provider stores a part only with the digest it was declared
  with. -/
  bindDigest : Bool
  /-- An abort is confirmed only once the create request cannot land. -/
  abortWaitsCreate : Bool
  /-- A completion needs the session and consumes it and the request. -/
  sessionRule : Bool
  deriving DecidableEq, Repr

/-- The specification: every rule in force. -/
def Rules.strict : Rules := ⟨true, true, true, true⟩

/-! ## Steps -/

/-- One step of one actor. -/
inductive Event where
  /-- Any step of the pipeline. -/
  | cache (e : Hub.Cache.Event)
  /-- An uploader is admitted to write a key in parts. -/
  | begin (id : Nat) (key : Key) (placement : Placement) (size now : Nat)
  /-- The create request arrives: the provider creates the session. -/
  | createLand (id : Nat)
  /-- The Hub records the provider's reply to the create. -/
  | created (id : Nat)
  /-- The create request can no longer land: the closer's clock is past its
  expiry by the skew bound. -/
  | createClose (id now : Nat)
  /-- The Hub declares a part and signs its URL. -/
  | partIssue (id : Nat) (part : Part) (now : Nat)
  /-- A part arrives at the provider. -/
  | partLand (id : Nat) (part : Part)
  /-- The Hub dispatches the complete request. -/
  | completeSend (id now : Nat)
  /-- The complete request arrives: the parts become the object. -/
  | completeLand (id etag : Nat)
  /-- The complete request can no longer land: the closer's clock is past
  its expiry by the skew bound. -/
  | completeClose (id now : Nat)
  /-- The Hub records that it observed the object and no session. -/
  | completed (id : Nat)
  /-- The Hub starts aborting the upload. -/
  | abortSend (id : Nat)
  /-- An abort request arrives: the ticket's sessions are discarded. -/
  | abortLand (id : Nat)
  /-- The Hub records that it observed no session. -/
  | abortConfirm (id : Nat)
  /-- The Hub gives the abort up, releases the ticket, and records the
  leak. -/
  | giveUp (id now : Nat)
  /-- The Hub observed the leaked session gone and consumes the record. -/
  | leakSettle (id : Nat)
  /-- A finished row whose ticket is no longer active, and whose complete
  request can no longer land, is deleted. -/
  | prune (id : Nat)

/-- Why a step is refused. -/
inductive Refusal where
  /-- The pipeline refuses its part of the step. -/
  | pipeline (why : Hub.Cache.Refusal)
  /-- An upload row with this ticket identity exists. -/
  | rowExists
  /-- Held bytes change only by giving an upload up and settling it. -/
  | holdDirect
  /-- The ticket is a multipart ticket: bytes arrive only by completion. -/
  | multipartTicket
  /-- The ticket's upload row is not settled. -/
  | uploadUnsettled
  /-- No upload row has this ticket. -/
  | noSuchUpload
  /-- The row is not in a phase the step applies to. -/
  | wrongPhase
  /-- No create request for the ticket is in flight. -/
  | createNotFlying
  /-- The provider has no session for the ticket. -/
  | noSession
  /-- The request is already closed. -/
  | notOpen
  /-- The request's signature may still be valid at the provider. -/
  | requestLive
  /-- The upload's lifetime has passed. -/
  | expired
  /-- A part with this number is already declared. -/
  | partNumberTaken
  /-- The declared parts would exceed the reservation. -/
  | partsExceedSize
  /-- The part is not declared with this number, digest, and size. -/
  | partUndeclared
  /-- No part is declared. -/
  | noParts
  /-- No complete request for the ticket is in flight. -/
  | completeNotFlying
  /-- The session does not hold exactly the declared parts. -/
  | partsIncomplete
  /-- No object was written under the ticket. -/
  | notWritten
  /-- The create request may still land. -/
  | createOpen
  /-- The complete request may still land. -/
  | completeOpen
  /-- The provider still has a session for the ticket. -/
  | sessionExists
  /-- The ticket is still active. -/
  | ticketActive
  deriving DecidableEq, Repr

/-- The declared size of a ticket's upload row; zero when there is no
row. -/
def rowSize (m : State) (id : Nat) : Nat :=
  match findRow m.uploads id with
  | some u => u.size
  | none => 0

/-- The bytes on the part-leak records of one ticket. -/
def leakedOf (m : State) (id : Nat) : Nat :=
  leakBytes (m.leaks.filter fun x => decide (x.ticket = id))

/-- The pipeline steps a step of this protocol takes in the same
transaction, in order. -/
def cacheEvents (m : State) : Event → List Hub.Cache.Event
  | .cache e => [e]
  | .begin id key placement size now => [.ticketBegin id key placement size now]
  | .completeLand id etag => [.upload id etag]
  | .giveUp id now => [.hold (rowSize m id), .ticketRecover id now]
  | .leakSettle id => [.unhold (leakedOf m id)]
  | _ => []

/-- The pipeline's own guard for a step, with its reason. -/
def cacheGuard (w : World) (tm : Hub.Cache.Timing) (m : State) (e : Hub.Cache.Event) :
    Bool × Refusal :=
  (Hub.Cache.allowed .strict w tm m.cache e, .pipeline (reason .strict w tm m.cache e))

/-- Whether a ticket may be released: it has no upload row, or the row is
settled. -/
def released (rules : Rules) (m : State) (id : Nat) : Bool :=
  match findRow m.uploads id with
  | some u => !rules.holdUntilSettled || u.phase.settled
  | none => true

/-- What this protocol adds to the guard of a pipeline step. -/
def cacheExtra (rules : Rules) (m : State) : Hub.Cache.Event → List (Bool × Refusal)
  | .ticketBegin id _ _ _ _ => [((findRow m.uploads id).isNone, .rowExists)]
  | .hold _ => [(false, .holdDirect)]
  | .unhold _ => [(false, .holdDirect)]
  | .upload id _ => [((findRow m.uploads id).isNone, .multipartTicket)]
  | .ticketComplete id _ => [(released rules m id, .uploadUnsettled)]
  | .ticketRecover id _ => [(released rules m id, .uploadUnsettled)]
  | .ticketAbort id _ => [(released rules m id, .uploadUnsettled)]
  | _ => []

/-- Whether the provider's session of a ticket holds exactly the parts the
row declares. With `bound` off only the part numbers are compared. -/
def sessionExact (bound : Bool) (m : State) (id : Nat) : Bool :=
  match findSession m.sessions id, findRow m.uploads id with
  | some x, some u =>
    decide (x.parts.length = u.parts.length) &&
      u.parts.all fun p =>
        if bound then decide (p ∈ x.parts) else x.parts.any fun q => decide (q.number = p.number)
  | _, _ => false

/-- Whether an object was written under a ticket. -/
def written (m : State) (id : Nat) : Bool :=
  match findTicket m.cache.tickets id with
  | some t => t.written
  | none => false

/-- The guards of a step, in the order they are checked, each with the
reason given when it fails. A step is allowed when all hold. -/
def guards (rules : Rules) (w : World) (tm : Hub.Cache.Timing) (m : State) :
    Event → List (Bool × Refusal)
  | .cache e => cacheExtra rules m e ++ [cacheGuard w tm m e]
  | .begin id key placement size now =>
    [((findRow m.uploads id).isNone, .rowExists),
     cacheGuard w tm m (.ticketBegin id key placement size now)]
  | .createLand id => [(decide (id ∈ m.creates), .createNotFlying)]
  | .created id =>
    [((findRow m.uploads id).isSome, .noSuchUpload),
     (rowIs m.uploads id fun u => decide (u.phase = .creating), .wrongPhase),
     (hasSession m.sessions id, .noSession)]
  | .createClose id now =>
    [((findRow m.uploads id).isSome, .noSuchUpload),
     (rowIs m.uploads id fun u => u.createOpen, .notOpen),
     (rowIs m.uploads id fun u => decide (u.createUntil + tm.skew ≤ now), .requestLive)]
  | .partIssue id part now =>
    [((findRow m.uploads id).isSome, .noSuchUpload),
     (rowIs m.uploads id fun u => decide (u.phase = .ready), .wrongPhase),
     (rowIs m.uploads id fun u => decide (now < u.expires), .expired),
     (rowIs m.uploads id fun u => !u.parts.any fun p => decide (p.number = part.number),
       .partNumberTaken),
     (rowIs m.uploads id fun u => decide (partBytes u.parts + part.size ≤ u.size),
       .partsExceedSize)]
  | .partLand id part =>
    [(hasSession m.sessions id, .noSession),
     (rowIs m.uploads id fun u =>
        if rules.bindDigest then decide (part ∈ u.parts)
        else u.parts.any fun p => decide (p.number = part.number) && decide (p.size = part.size),
       .partUndeclared)]
  | .completeSend id now =>
    [((findRow m.uploads id).isSome, .noSuchUpload),
     (rowIs m.uploads id fun u => decide (u.phase = .ready), .wrongPhase),
     (rowIs m.uploads id fun u => decide (now < u.expires), .expired),
     (rowIs m.uploads id fun u => !u.parts.isEmpty, .noParts)]
  | .completeLand id etag =>
    [(!rules.sessionRule || decide (id ∈ m.completes), .completeNotFlying),
     (!rules.sessionRule || hasSession m.sessions id, .noSession),
     (!rules.sessionRule || sessionExact rules.bindDigest m id, .partsIncomplete),
     cacheGuard w tm m (.upload id etag)]
  | .completeClose id now =>
    [((findRow m.uploads id).isSome, .noSuchUpload),
     (rowIs m.uploads id fun u => u.completeOpen, .notOpen),
     (rowIs m.uploads id fun u => decide (u.completeUntil + tm.skew ≤ now), .requestLive)]
  | .completed id =>
    [((findRow m.uploads id).isSome, .noSuchUpload),
     (rowIs m.uploads id fun u => decide (u.phase = .completing), .wrongPhase),
     (written m id, .notWritten),
     (!hasSession m.sessions id, .sessionExists)]
  | .abortSend id =>
    [((findRow m.uploads id).isSome, .noSuchUpload),
     (rowIs m.uploads id fun u =>
        decide (u.phase = .creating) || decide (u.phase = .ready) ||
          decide (u.phase = .completing), .wrongPhase)]
  | .abortLand id =>
    [((findRow m.uploads id).isSome, .noSuchUpload),
     (rowIs m.uploads id fun u => decide (u.phase = .aborting) || decide (u.phase = .leaked),
       .wrongPhase)]
  | .abortConfirm id =>
    [((findRow m.uploads id).isSome, .noSuchUpload),
     (rowIs m.uploads id fun u => decide (u.phase = .aborting), .wrongPhase),
     (rowIs m.uploads id fun u => !rules.abortWaitsCreate || !u.createOpen, .createOpen),
     (!hasSession m.sessions id, .sessionExists)]
  | .giveUp id now =>
    [((findRow m.uploads id).isSome, .noSuchUpload),
     (rowIs m.uploads id fun u => decide (u.phase = .aborting), .wrongPhase),
     (rowIs m.uploads id fun u => !u.createOpen, .createOpen),
     (rowIs m.uploads id fun u => !u.completeOpen, .completeOpen),
     cacheGuard w tm m (.hold (rowSize m id)),
     cacheGuard w tm m (.ticketRecover id now)]
  | .leakSettle id =>
    [((findRow m.uploads id).isSome, .noSuchUpload),
     (rowIs m.uploads id fun u => decide (u.phase = .leaked), .wrongPhase),
     (rowIs m.uploads id fun u => !u.createOpen, .createOpen),
     (!hasSession m.sessions id, .sessionExists),
     cacheGuard w tm m (.unhold (leakedOf m id))]
  | .prune id =>
    [((findRow m.uploads id).isSome, .noSuchUpload),
     (rowIs m.uploads id fun u => decide (u.phase = .completed) || decide (u.phase = .aborted),
       .wrongPhase),
     (rowIs m.uploads id fun u => !u.completeOpen, .completeOpen),
     (match findTicket m.cache.tickets id with
       | some t => !t.active
       | none => true, .ticketActive)]

/-- Whether a step may happen: every guard holds. -/
def allowed (rules : Rules) (w : World) (tm : Hub.Cache.Timing) (m : State) (e : Event) : Bool :=
  (guards rules w tm m e).all (·.1)

/-- A part stored into a session: it replaces the part with its number. -/
def storePart (part : Part) (x : Session) : Session :=
  { x with parts := (x.parts.filter fun p => !decide (p.number = part.number)) ++ [part] }

/-- What a step does to the upload rows, the sessions, the requests in
flight, and the part-leak records. -/
def applyLayer (rules : Rules) (mt : Timing) (m : State) : Event → State
  | .cache _ => m
  | .begin id key placement size now =>
    { m with
      uploads := m.uploads ++
        [{ ticket := id, loc := ⟨placement, key⟩, size := size,
           expires := now + mt.uploadLifetime, createUntil := now + mt.requestLifetime,
           completeUntil := 0, phase := .creating, createOpen := true,
           completeOpen := false, parts := [] }]
      creates := id :: m.creates }
  | .createLand id =>
    { m with sessions := m.sessions ++ [{ ticket := id, parts := [] }],
             creates := m.creates.filter fun c => !decide (c = id) }
  | .created id =>
    { m with uploads := setRow m.uploads id fun u =>
        { u with phase := .ready, createOpen := false } }
  | .createClose id _ =>
    { m with uploads := setRow m.uploads id fun u => { u with createOpen := false },
             creates := m.creates.filter fun c => !decide (c = id) }
  | .partIssue id part _ =>
    { m with uploads := setRow m.uploads id fun u => { u with parts := u.parts ++ [part] } }
  | .partLand id part =>
    { m with sessions := m.sessions.map fun x => if x.ticket = id then storePart part x else x }
  | .completeSend id now =>
    { m with uploads := setRow m.uploads id fun u =>
               { u with phase := .completing, completeOpen := true,
                        completeUntil := now + mt.requestLifetime },
             completes := id :: m.completes }
  | .completeLand id _ =>
    if rules.sessionRule then
      { m with sessions := m.sessions.filter fun x => !decide (x.ticket = id),
               completes := m.completes.filter fun c => !decide (c = id) }
    else m
  | .completeClose id _ =>
    { m with uploads := setRow m.uploads id fun u => { u with completeOpen := false },
             completes := m.completes.filter fun c => !decide (c = id) }
  | .completed id =>
    { m with uploads := setRow m.uploads id fun u => { u with phase := .completed } }
  | .abortSend id =>
    { m with uploads := setRow m.uploads id fun u => { u with phase := .aborting } }
  | .abortLand id => { m with sessions := m.sessions.filter fun x => !decide (x.ticket = id) }
  | .abortConfirm id =>
    { m with uploads := setRow m.uploads id fun u => { u with phase := .aborted } }
  | .giveUp id _ =>
    { m with
      uploads := setRow m.uploads id fun u => { u with phase := .leaked }
      leaks := m.leaks ++
        match findRow m.uploads id with
        | some u => [{ ticket := id, loc := u.loc, bytes := u.size }]
        | none => [] }
  | .leakSettle id =>
    { m with uploads := setRow m.uploads id fun u => { u with phase := .aborted },
             leaks := m.leaks.filter fun x => !decide (x.ticket = id) }
  | .prune id => { m with uploads := m.uploads.filter fun u => !decide (u.ticket = id) }

/-- What a step does: its pipeline steps, if it has any, and its own
effect, in one transaction. -/
def apply (rules : Rules) (w : World) (tm : Hub.Cache.Timing) (mt : Timing) (m : State)
    (e : Event) : State :=
  { applyLayer rules mt m e with
    cache := (cacheEvents m e).foldl (Hub.Cache.apply .strict w tm) m.cache }

/-- One step under a set of rules. -/
def StepUnder (rules : Rules) (w : World) (tm : Hub.Cache.Timing) (mt : Timing) (m n : State) :
    Prop :=
  ∃ e, allowed rules w tm m e = true ∧ n = apply rules w tm mt m e

/-- One step of the specified protocol. -/
def Step (w : World) (tm : Hub.Cache.Timing) (mt : Timing) (m n : State) : Prop :=
  StepUnder .strict w tm mt m n

/-- A state the specified protocol reaches from an empty cache. -/
def Reachable (w : World) (tm : Hub.Cache.Timing) (mt : Timing) (m : State) : Prop :=
  Star (Step w tm mt) State.initial m

/-! ## Deciding and replaying -/

/-- The reason of the first guard that fails, if any does. -/
def firstFailing (gs : List (Bool × Refusal)) : Option Refusal :=
  (gs.find? fun g => !g.1).map (·.2)

omit [Placements] in
/-- No guard fails exactly when every guard holds. -/
theorem firstFailing_none (gs : List (Bool × Refusal)) :
    firstFailing gs = none ↔ gs.all (·.1) = true := by
  induction gs with
  | nil => simp [firstFailing]
  | cons g rest ih =>
    cases hg : g.1
    · simp [firstFailing, hg]
    · simp [firstFailing, hg]

/-- The executable decision for one step: accepted, or the reason of the
first guard that fails. -/
def check (rules : Rules) (w : World) (tm : Hub.Cache.Timing) (m : State) (e : Event) :
    Except Refusal Unit :=
  match firstFailing (guards rules w tm m e) with
  | none => .ok ()
  | some why => .error why

variable {rules : Rules} {w : World} {tm : Hub.Cache.Timing} {mt : Timing}

/-- A step the check accepts is allowed. -/
theorem check_sound {m : State} {e : Event} (accepted : check rules w tm m e = .ok ()) :
    allowed rules w tm m e = true := by
  unfold check at accepted
  split at accepted
  · next none_ => exact (firstFailing_none _).mp none_
  · cases accepted

/-- An allowed step is accepted. -/
theorem check_complete {m : State} {e : Event} (ok : allowed rules w tm m e = true) :
    check rules w tm m e = .ok () := by
  unfold check
  rw [(firstFailing_none _).mpr ok]

/-- Replays steps from a state, stopping at the first refusal with its
position and reason. -/
def replayFrom (rules : Rules) (w : World) (tm : Hub.Cache.Timing) (mt : Timing) (index : Nat)
    (m : State) : List Event → Except (Nat × Refusal) State
  | [] => .ok m
  | e :: rest =>
    match check rules w tm m e with
    | .ok () => replayFrom rules w tm mt (index + 1) (apply rules w tm mt m e) rest
    | .error why => .error (index, why)

/-- Replays steps from a state, stopping at the first refusal. -/
def replay (rules : Rules) (w : World) (tm : Hub.Cache.Timing) (mt : Timing) (m : State)
    (events : List Event) : Except (Nat × Refusal) State :=
  replayFrom rules w tm mt 0 m events

/-- Replays steps from a state, recording for each whether it was accepted.
A refused step changes nothing and the replay continues. -/
def trace (rules : Rules) (w : World) (tm : Hub.Cache.Timing) (mt : Timing) (m : State) :
    List Event → List (Except Refusal Unit) × State
  | [] => ([], m)
  | e :: rest =>
    match check rules w tm m e with
    | .ok () =>
      (.ok () :: (trace rules w tm mt (apply rules w tm mt m e) rest).1,
        (trace rules w tm mt (apply rules w tm mt m e) rest).2)
    | .error why => (.error why :: (trace rules w tm mt m rest).1, (trace rules w tm mt m rest).2)

/-- A replay that finishes took only steps of the protocol. -/
theorem replayFrom_reaches :
    ∀ (events : List Event) (index : Nat) (m n : State),
      replayFrom rules w tm mt index m events = .ok n → Star (StepUnder rules w tm mt) m n
  | [], _, m, n, done => by
    simp only [replayFrom, Except.ok.injEq] at done
    exact done ▸ .refl m
  | e :: rest, index, m, n, done => by
    simp only [replayFrom] at done
    split at done
    · next accepted =>
      exact Star.head ⟨e, check_sound accepted, rfl⟩ (replayFrom_reaches rest _ _ n done)
    · cases done

/-- A replay that finishes took only steps of the protocol. -/
theorem replay_reaches {events : List Event} {m n : State}
    (done : replay rules w tm mt m events = .ok n) : Star (StepUnder rules w tm mt) m n :=
  replayFrom_reaches events 0 m n done

/-- A trace takes only steps of the protocol. -/
theorem trace_reaches :
    ∀ (events : List Event) (m : State),
      Star (StepUnder rules w tm mt) m (trace rules w tm mt m events).2
  | [], m => .refl m
  | e :: rest, m => by
    simp only [trace]
    split
    · next accepted => exact Star.head ⟨e, check_sound accepted, rfl⟩ (trace_reaches rest _)
    · exact trace_reaches rest m

/-! ## Rows -/

/-- The row found for a ticket is a row of that ticket. -/
theorem findRow_some {uploads : List Upload} {id : Nat} {u : Upload}
    (found : findRow uploads id = some u) : u ∈ uploads ∧ u.ticket = id :=
  ⟨List.mem_of_find?_eq_some found, by simpa using List.find?_some found⟩

/-- A row after a rewrite is an old row, rewritten if it is the ticket's. -/
theorem mem_setRow {uploads : List Upload} {id : Nat} {f : Upload → Upload} {u' : Upload}
    (mem : u' ∈ setRow uploads id f) :
    ∃ u ∈ uploads, u' = if u.ticket = id then f u else u := by
  obtain ⟨u, hu, rfl⟩ := List.mem_map.mp mem
  exact ⟨u, hu, rfl⟩

/-- Looking a ticket's row up after a rewrite that keeps the ticket gives
the rewritten row; another ticket's row is as it was. -/
theorem findRow_setRow {f : Upload → Upload} (keeps : ∀ u, (f u).ticket = u.ticket)
    (id other : Nat) :
    ∀ uploads : List Upload,
      findRow (setRow uploads id f) other =
        if other = id then (findRow uploads other).map f else findRow uploads other
  | [] => by simp [findRow, setRow]
  | u :: rest => by
    have ih := findRow_setRow keeps id other rest
    simp only [findRow, setRow, List.map_cons, List.find?_cons] at ih ⊢
    have kept : (if u.ticket = id then f u else u).ticket = u.ticket := by
      split
      · exact keeps u
      · rfl
    rw [kept]
    cases here : decide (u.ticket = other) with
    | false => exact ih
    | true =>
      have at_ : u.ticket = other := of_decide_eq_true here
      by_cases same : other = id
      · have named : u.ticket = id := at_.trans same
        simp [named, same]
      · have apart : ¬ u.ticket = id := fun named => same (at_.symm.trans named)
        simp [apart, same]

/-! ## What backs each guard -/

open Hub.Sql in
/-- The guards of the Hub's transactions and what backs each. The provider's
steps (`createLand`, `partLand`, `completeLand`, `abortLand`) are not
transactions and have no entry. -/
def backing : List GuardDecl :=
  [ { transition := "begin", guard := "no upload row with this ticket",
      backing := .uniqueKey, row := "cache_multipart_uploads.ticket_id" },
    { transition := "begin", guard := "the pipeline's ticketBegin guards",
      backing := .sharedGuardRow, row := "cache_gc_state (locked first)" },
    { transition := "ticketBegin", guard := "no upload row with this ticket",
      backing := .uniqueKey, row := "cache_multipart_uploads.ticket_id" },
    { transition := "hold", guard := "held bytes change only inside giveUp and leakSettle",
      backing := .stableFact, row := "no other transaction writes org_usage.held_bytes" },
    { transition := "ticketComplete", guard := "the ticket's upload row is absent or settled",
      backing := .lockedRow, row := "cache_multipart_uploads (locked with the ticket)" },
    { transition := "ticketRecover", guard := "the ticket's upload row is absent or settled",
      backing := .lockedRow, row := "cache_multipart_uploads (locked with the ticket)" },
    { transition := "ticketAbort", guard := "the ticket's upload row is absent or settled",
      backing := .lockedRow, row := "cache_multipart_uploads (locked with the ticket)" },
    { transition := "created", guard := "the row is creating",
      backing := .compareAndSwap, row := "cache_multipart_uploads.state" },
    { transition := "createClose", guard := "the create request is open",
      backing := .compareAndSwap, row := "cache_multipart_uploads.create_open" },
    { transition := "createClose", guard := "the clock is past the request's expiry and skew",
      backing := .stableFact, row := "cache_multipart_uploads.create_until is written once" },
    { transition := "partIssue", guard := "the row is ready and unexpired",
      backing := .compareAndSwap, row := "cache_multipart_uploads.state" },
    { transition := "partIssue", guard := "the part number is not declared",
      backing := .uniqueKey, row := "cache_multipart_parts(ticket_id, part_number)" },
    { transition := "partIssue", guard := "the declared sizes fit the reservation",
      backing := .compareAndSwap, row := "cache_multipart_uploads.declared_bytes" },
    { transition := "completeSend", guard := "the row is ready, unexpired, and has a part",
      backing := .compareAndSwap, row := "cache_multipart_uploads.state" },
    { transition := "completeClose", guard := "the complete request is open",
      backing := .compareAndSwap, row := "cache_multipart_uploads.complete_open" },
    { transition := "completeClose", guard := "the clock is past the request's expiry and skew",
      backing := .stableFact, row := "cache_multipart_uploads.complete_until is written once" },
    { transition := "completed", guard := "the row is completing",
      backing := .compareAndSwap, row := "cache_multipart_uploads.state" },
    { transition := "completed", guard := "the object exists and no session does",
      backing := .stableFact,
      row := "provider: the ticket holds the key; the create is closed" },
    { transition := "abortSend", guard := "the row is creating, ready, or completing",
      backing := .compareAndSwap, row := "cache_multipart_uploads.state" },
    { transition := "abortConfirm", guard := "the row is aborting with the create closed",
      backing := .compareAndSwap, row := "cache_multipart_uploads.state" },
    { transition := "abortConfirm", guard := "no session exists",
      backing := .stableFact,
      row := "provider: the create is closed, so no session can appear" },
    { transition := "giveUp", guard := "the row is aborting with both requests closed",
      backing := .compareAndSwap, row := "cache_multipart_uploads.state" },
    { transition := "giveUp", guard := "the pipeline's hold guard: the held bytes fit the quota",
      backing := .compareAndSwap, row := "org_usage.used_bytes" },
    { transition := "giveUp", guard := "the pipeline's ticketRecover guards",
      backing := .compareAndSwap, row := "cache_write_tickets.state" },
    { transition := "leakSettle", guard := "the row is leaked with the create closed",
      backing := .compareAndSwap, row := "cache_multipart_uploads.state" },
    { transition := "leakSettle", guard := "the pipeline's unhold guard: the bytes are held",
      backing := .compareAndSwap, row := "org_usage.held_bytes" },
    { transition := "leakSettle", guard := "no session exists",
      backing := .stableFact,
      row := "provider: the create is closed, so no session can appear" },
    { transition := "prune", guard := "the row is completed or aborted with the complete closed",
      backing := .compareAndSwap, row := "cache_multipart_uploads.state" },
    { transition := "prune", guard := "the ticket is not active",
      backing := .lockedRow, row := "cache_write_tickets (locked with the row)" } ]

omit [Placements] in
/-- Every guard of every transaction is backed. -/
theorem guards_backed : Hub.Sql.allBacked backing = true := by
  decide

end Hub.Cache.Multipart
