import Hub.Cache.Check
import Hub.Sql.Guard

/-!
# Replication between placements, and placement repair

A deployment keeps a cache on several placements. This module specifies how
an object gets from one placement to another, how a placement is recorded as
holding a store path completely, and how a placement that lost an object
gets it back.

## Replication is a layer over the pipeline

A copy is **an upload whose bytes come from another placement**. It takes a
write ticket on the destination, like any upload, and its bytes arrive under
that ticket. So a copy is made of the pipeline's own steps
(`Hub.Cache.Protocol`), and everything proved of the pipeline holds of a
cache that replicates: the quota, the ticket fences, the exclusion between
uploads and collection, and the rule that a narinfo is admitted to a
placement only when its archive and every narinfo it refers to are already
stored there. A closure is therefore copied dependencies first, archive
before narinfo, with no rule of its own.

The layer adds two tables and four steps.

* `copies` (`Copy`): one row per copy in progress, keyed by the destination
  ticket. It records the source placement and the identity the last
  inventory observed at the source.
* `complete`: the **completeness marks**, pairs of a placement and a store
  path. A mark says reads of that store path may be served from that
  placement.

```text
 copyBegin ---> ticket active on the destination, copy row
                   |
                transfer ---> bytes on the destination ---> ticketComplete
                   |
                   +--- ticketAbort, ticketRecover (ordinary pipeline steps)
```

* **`copyBegin`** is the pipeline's `ticketBegin` on the destination, for
  the size the inventory observed at the source, plus the copy row. It is
  refused unless the source's presence row is `present` and no ticket may
  have changed the key since.
* **`transfer`** is the provider's server-side copy landing: the pipeline's
  `upload` under the destination ticket, with the source object's tag. The
  copy request names the source version, as a conditional delete names the
  version it removes, and is refused if the source no longer holds exactly
  the reviewed object.
* A plain **`upload`** under a ticket that has a copy row is refused: the
  ticket's capability is a server-side copy, and no client holds a
  capability to write under it.
* Completing, recovering, aborting, covering, and pruning the destination
  ticket are ordinary pipeline steps. The copy row lives exactly as long as
  its ticket is active: the transaction that takes the ticket out of
  `active` deletes the row.
* **`placementComplete`** records a mark. It is refused unless the store path is
  an active object, the presence row of its narinfo on that placement is
  `present`, and no ticket may have changed that key. Because a narinfo is
  only ever stored beside its whole closure, that one row is enough.
* **`placementClear`** removes a mark and is always allowed.
* Every pipeline transaction that tombstones or removes an object, or
  records a narinfo `missing` on a placement, removes the marks it
  invalidates in the same transaction (`keepMark`).

## Repair

Repair is `copyBegin` onto a placement whose presence row for the key is
`missing`, from a placement where it is `present`. In the model a placement
lacks a live object's bytes when the object was never copied there, or when
a collection deleted them there, gave the deletion up on another placement,
and an inventory revived the object. A provider that loses bytes by itself
is outside the model (see the assumptions); the specified response to it is
the same: the inventory records `missing`, the publication removes the
mark, and the object is copied back.

## What backs each guard

`guards` lists them. The two that read another table are the ones that make
this a layer: `copyBegin` reads the source's presence row and the ticket
table under the collection-state row lock that `ticketBegin` already takes
first, and `placementComplete` reads the catalog and the presence row under the
same lock, which every transaction that could invalidate the mark takes.

## Assumptions

* The Hub is the only writer of the cache's keys, and nothing but a delete
  request of the Hub removes an object from a placement.
* The provider's server-side copy is conditional on the source version and
  gives the destination object a fresh upload version, as any upload does.
* A copy capability stops working before its ticket may be recovered, as an
  upload capability does (`Hub.Cache.capability_dead_before_recovery`).

## Weakened rules

`Rules` switches two rules off, for the counterexamples of
`Hub.Cache.Replicate.Counterexample`: admission of a copied narinfo without
its closure, and keeping marks across a tombstone.

## Theorems

* `check_sound`, `check_complete`: the executable check decides the guard.
* `replayFrom_reaches`, `replay_reaches`, `trace_reaches`: a replay takes
  only steps of the protocol.
* `guards_backed`: every listed guard is backed.
-/

namespace Hub.Cache.Replicate

variable [Placements]

/-! ## State -/

/-- One copy in progress. -/
structure Copy where
  /-- The destination ticket. -/
  ticket : Nat
  /-- The placement the bytes come from. -/
  source : Placement
  /-- The identity the last inventory observed at the source. -/
  expect : Identity
  deriving DecidableEq, Repr

/-- A cache that replicates: the pipeline's state, the copies in progress,
and the completeness marks. -/
structure State where
  /-- The pipeline's state. -/
  cache : Hub.Cache.State
  /-- The copies in progress. -/
  copies : List Copy
  /-- The completeness marks: a placement and a store path it holds
  completely. -/
  complete : List (Placement × Hash)

/-- An empty cache. -/
def State.initial : State :=
  { cache := Hub.Cache.State.initial, copies := [], complete := [] }

/-- Which rules of the layer are in force. -/
structure Rules where
  /-- A transaction that tombstones or removes an object, or records its
  narinfo missing on a placement, removes the marks it invalidates. -/
  dropMarks : Bool
  /-- A copied narinfo is admitted only with its archive and its references
  already on the destination. Off admits it on the ticket checks alone. -/
  closureFirst : Bool
  deriving DecidableEq, Repr

/-- The specification: every rule in force. -/
def Rules.strict : Rules := ⟨true, true⟩

/-! ## Steps -/

/-- One step of one actor. -/
inductive Event where
  /-- A step of the pipeline. -/
  | cache (e : Hub.Cache.Event)
  /-- The replicator begins a copy of a key from one placement to another. -/
  | copyBegin (id : Nat) (key : Key) (source destination : Placement) (now : Nat)
  /-- The provider's server-side copy lands on the destination. -/
  | transfer (id : Nat)
  /-- A placement is recorded as holding a store path completely. -/
  | placementComplete (placement : Placement) (hash : Hash)
  /-- A completeness mark is removed. -/
  | placementClear (placement : Placement) (hash : Hash)

/-- The copy row of a ticket. -/
def findCopy (copies : List Copy) (id : Nat) : Option Copy :=
  copies.find? fun c => decide (c.ticket = id)

/-- Whether a pipeline step is one a client may take: any step but an upload
under a ticket that belongs to a copy. -/
def clientStep (copies : List Copy) : Hub.Cache.Event → Bool
  | .upload id _ => (findCopy copies id).isNone
  | _ => true

/-- The ticket checks of an admission, without the check that a narinfo's
archive and references are on the placement. Only the weakened rule uses
it. -/
def admittedBare (w : World) (s : Hub.Cache.State) (id : Nat) (key : Key) (size : Nat) : Bool :=
  (findTicket s.tickets id).isNone &&
    !(s.tickets.any fun t => t.active && decide (t.key = key)) &&
    decide (s.reserved + s.used + s.held + size ≤ w.quota)

/-- Whether a presence row records an object. -/
def Pres.isPresent : Pres → Bool
  | .present _ => true
  | _ => false

/-- Whether a step may happen. -/
def allowed (rules : Rules) (w : World) (tm : Timing) (s : State) : Event → Bool
  | .cache e => Hub.Cache.allowed .strict w tm s.cache e && clientStep s.copies e
  | .copyBegin id key source destination now =>
    !decide (source = destination) &&
      match s.cache.presence ⟨source, key⟩ with
      | .present i =>
        !dirtyOn s.cache.tickets key &&
          if rules.closureFirst then
            Hub.Cache.allowed .strict w tm s.cache (.ticketBegin id key destination i.size now)
          else admittedBare w s.cache id key i.size
      | _ => false
  | .transfer id =>
    match findCopy s.copies id, findTicket s.cache.tickets id with
    | some c, some t =>
      t.active && decide (s.cache.store ⟨c.source, t.key⟩ = some c.expect)
    | _, _ => false
  | .placementComplete placement hash =>
    isActive s.cache.objects hash &&
      Pres.isPresent (s.cache.presence ⟨placement, .narinfo hash⟩) &&
      !dirtyOn s.cache.tickets (.narinfo hash)
  | .placementClear _ _ => true

/-- Whether a mark survives a pipeline transaction: its store path is still
an active object and its narinfo is not recorded missing on the placement. -/
def keepMark (cache : Hub.Cache.State) (mark : Placement × Hash) : Bool :=
  isActive cache.objects mark.2 &&
    !decide (cache.presence ⟨mark.1, .narinfo mark.2⟩ = .missing)

/-- Whether a copy row survives a pipeline transaction: its ticket is still
active. -/
def keepCopy (cache : Hub.Cache.State) (c : Copy) : Bool :=
  cache.tickets.any fun t => t.active && decide (t.id = c.ticket)

/-- What a step does. -/
def apply (rules : Rules) (w : World) (tm : Timing) (s : State) : Event → State
  | .cache e =>
    { cache := Hub.Cache.apply .strict w tm s.cache e
      copies := s.copies.filter (keepCopy (Hub.Cache.apply .strict w tm s.cache e))
      complete :=
        if rules.dropMarks then
          s.complete.filter (keepMark (Hub.Cache.apply .strict w tm s.cache e))
        else s.complete }
  | .copyBegin id key source destination now =>
    match s.cache.presence ⟨source, key⟩ with
    | .present i =>
      { s with
        cache := Hub.Cache.apply .strict w tm s.cache (.ticketBegin id key destination i.size now)
        copies := s.copies ++ [⟨id, source, i⟩] }
    | _ => s
  | .transfer id =>
    match findCopy s.copies id with
    | some c => { s with cache := Hub.Cache.apply .strict w tm s.cache (.upload id c.expect.etag) }
    | none => s
  | .placementComplete placement hash => { s with complete := s.complete ++ [(placement, hash)] }
  | .placementClear placement hash =>
    { s with complete := s.complete.filter fun m => !decide (m = (placement, hash)) }

/-- One step under a set of rules. -/
def StepUnder (rules : Rules) (w : World) (tm : Timing) (s t : State) : Prop :=
  ∃ e, allowed rules w tm s e = true ∧ t = apply rules w tm s e

/-- One step of the specified protocol. -/
def Step (w : World) (tm : Timing) (s t : State) : Prop :=
  StepUnder .strict w tm s t

/-- A state the specified protocol reaches from an empty cache. -/
def Reachable (w : World) (tm : Timing) (s : State) : Prop :=
  Star (Step w tm) State.initial s

/-! ## Refusals -/

/-- Why a step is refused. -/
inductive Refusal where
  /-- The pipeline refuses the step, for its own reason. -/
  | cache (why : Hub.Cache.Refusal)
  /-- The ticket belongs to a copy; only the copy may write under it. -/
  | copyTicket
  /-- The source and the destination are the same placement. -/
  | samePlacement
  /-- The source's presence row does not record an object. -/
  | sourceMissing
  /-- A ticket may have changed the source since it was inventoried. -/
  | sourceDirty
  /-- No copy row has this ticket. -/
  | noSuchCopy
  /-- The destination ticket is not active. -/
  | ticketNotActive
  /-- The source no longer holds the reviewed object. -/
  | sourceChanged
  /-- The store path is not an active object. -/
  | notActive
  /-- The narinfo is not recorded present on the placement. -/
  | notPresent
  /-- A ticket may have changed the narinfo since it was inventoried. -/
  | narinfoDirty
  deriving DecidableEq, Repr

/-- The reason a refused step is refused. Meaningful only when the step is
not allowed. -/
def reason (rules : Rules) (w : World) (tm : Timing) (s : State) : Event → Refusal
  | .cache e =>
    if Hub.Cache.allowed .strict w tm s.cache e then .copyTicket
    else .cache (Hub.Cache.reason .strict w tm s.cache e)
  | .copyBegin id key source destination now =>
    if source = destination then .samePlacement
    else
      match s.cache.presence ⟨source, key⟩ with
      | .present i =>
        if dirtyOn s.cache.tickets key then .sourceDirty
        else if rules.closureFirst then
          .cache (Hub.Cache.reason .strict w tm s.cache
            (.ticketBegin id key destination i.size now))
        else .cache .duplicate
      | _ => .sourceMissing
  | .transfer id =>
    match findCopy s.copies id, findTicket s.cache.tickets id with
    | some _, some t => if t.active then .sourceChanged else .ticketNotActive
    | some _, none => .ticketNotActive
    | none, _ => .noSuchCopy
  | .placementComplete placement hash =>
    if !isActive s.cache.objects hash then .notActive
    else if !Pres.isPresent (s.cache.presence ⟨placement, .narinfo hash⟩) then .notPresent
    else .narinfoDirty
  | .placementClear _ _ => .noSuchCopy

/-! ## Deciding and replaying -/

/-- Decides whether a step is allowed, and says why not. -/
def check (rules : Rules) (w : World) (tm : Timing) (s : State) (e : Event) :
    Except Refusal Unit :=
  if allowed rules w tm s e then .ok () else .error (reason rules w tm s e)

variable {rules : Rules} {w : World} {tm : Timing}

/-- A step the check accepts is allowed. -/
theorem check_sound {s : State} {e : Event} (accepted : check rules w tm s e = .ok ()) :
    allowed rules w tm s e = true := by
  unfold check at accepted
  split at accepted
  · assumption
  · cases accepted

/-- An allowed step is accepted. -/
theorem check_complete {s : State} {e : Event} (ok : allowed rules w tm s e = true) :
    check rules w tm s e = .ok () := by
  simp [check, ok]

/-- Replays steps from a state, stopping at the first refusal with its
position and reason. -/
def replayFrom (rules : Rules) (w : World) (tm : Timing) (index : Nat) (s : State) :
    List Event → Except (Nat × Refusal) State
  | [] => .ok s
  | e :: rest =>
    match check rules w tm s e with
    | .ok () => replayFrom rules w tm (index + 1) (apply rules w tm s e) rest
    | .error why => .error (index, why)

/-- Replays steps from a state, stopping at the first refusal. -/
def replay (rules : Rules) (w : World) (tm : Timing) (s : State) (events : List Event) :
    Except (Nat × Refusal) State :=
  replayFrom rules w tm 0 s events

/-- Replays steps from a state, recording for each whether it was accepted. A
refused step changes nothing and the replay continues. -/
def trace (rules : Rules) (w : World) (tm : Timing) (s : State) :
    List Event → List (Except Refusal Unit) × State
  | [] => ([], s)
  | e :: rest =>
    match check rules w tm s e with
    | .ok () =>
      (.ok () :: (trace rules w tm (apply rules w tm s e) rest).1,
        (trace rules w tm (apply rules w tm s e) rest).2)
    | .error why => (.error why :: (trace rules w tm s rest).1, (trace rules w tm s rest).2)

/-- A replay that finishes took only steps of the protocol. -/
theorem replayFrom_reaches :
    ∀ (events : List Event) (index : Nat) (s t : State),
      replayFrom rules w tm index s events = .ok t → Star (StepUnder rules w tm) s t
  | [], _, s, t, done => by
    simp only [replayFrom, Except.ok.injEq] at done
    exact done ▸ .refl s
  | e :: rest, index, s, t, done => by
    simp only [replayFrom] at done
    split at done
    · next accepted =>
      exact Star.head ⟨e, check_sound accepted, rfl⟩ (replayFrom_reaches rest _ _ t done)
    · cases done

/-- A replay that finishes took only steps of the protocol. -/
theorem replay_reaches {events : List Event} {s t : State}
    (done : replay rules w tm s events = .ok t) : Star (StepUnder rules w tm) s t :=
  replayFrom_reaches events 0 s t done

/-- A trace takes only steps of the protocol. -/
theorem trace_reaches :
    ∀ (events : List Event) (s : State),
      Star (StepUnder rules w tm) s (trace rules w tm s events).2
  | [], s => .refl s
  | e :: rest, s => by
    simp only [trace]
    split
    · next accepted => exact Star.head ⟨e, check_sound accepted, rfl⟩ (trace_reaches rest _)
    · exact trace_reaches rest s

/-! ## What backs each guard -/

open Hub.Sql in
/-- Every guard of the layer that reads something other than the row its own
statement writes, with what holds it true until commit. The guards of the
pipeline steps a copy is made of are listed in `Hub.Cache.guards`. -/
def guards : List GuardDecl :=
  [ { transition := "copyBegin", guard := "the destination ticket is admitted",
      backing := .sharedGuardRow,
      row := "cache_gc_state (locked first); every guard of ticketBegin, as listed there" },
    { transition := "copyBegin", guard := "the source's presence row records an object",
      backing := .sharedGuardRow,
      row := "cache_gc_state (locked first; publication and apply rewrite presence under it)" },
    { transition := "copyBegin", guard := "no ticket may have changed the source key",
      backing := .sharedGuardRow, row := "cache_gc_state (locked first; ticket begin takes it)" },
    { transition := "copyBegin", guard := "no copy row for this ticket",
      backing := .uniqueKey, row := "the copy table's key, the destination ticket" },
    { transition := "transfer", guard := "the source still holds the reviewed object",
      backing := .stableFact,
      row := "the provider compares the source version; the destination ticket fences the key" },
    { transition := "upload", guard := "the ticket has no copy row",
      backing := .stableFact,
      row := "a copy ticket issues no client capability, and the row outlives the active ticket" },
    { transition := "ticketComplete, ticketRecover, ticketAbort",
      guard := "the copy row is deleted with the ticket's transition out of active",
      backing := .compareAndSwap, row := "cache_write_tickets.state (same statement batch)" },
    { transition := "placementComplete", guard := "the store path is an active object",
      backing := .sharedGuardRow, row := "cache_gc_state (locked first; apply and reap take it)" },
    { transition := "placementComplete",
      guard := "the narinfo is recorded present and unchanged since",
      backing := .sharedGuardRow, row := "cache_gc_state (locked first)" },
    { transition := "gcApply, reap, inventoryPublish, job.complete",
      guard := "the marks the transaction invalidates are deleted with it",
      backing := .lockedRow, row := "the completeness marks of the store paths it writes" } ]

omit [Placements] in
/-- Every listed guard is backed. -/
theorem guards_backed : Hub.Sql.allBacked guards = true := by
  decide

end Hub.Cache.Replicate
