import Hub.Upload.Cleanup
import Hub.Upload.Journal
import Hub.Upload.Reaper
import Hub.Upload.Staging
import Hub.Upload.Counterexample
import Hub.Upload.Native
import Reference.Json
import Reference.Run

/-!
# Reference commands: direct uploads

`upload-session`, `upload-journal`, `upload-complete`, `upload-reaper`, and
`upload-cleanup`. Each replays a list of steps through the model's own
`check` and `apply` and prints, for every step, whether the model accepted it
and the reason if not, then a projection of the final state named after the
tables, columns, and journal keys an implementation has. A refused step
changes nothing and the replay continues, so one vector can show a stale
actor being refused and the work carrying on.

Sessions, effects, parts, and guard operations are numbers. Bytes are a
digest and a size. Every clock reading is the reading of the actor taking
the step, given in the step as `now`. `timing` is optional everywhere and
defaults field by field to `Hub.Upload.Timing.standard`.
-/

open Lean

namespace Reference.Upload

open Hub.Upload
open Hub.Store (Body)

/-! ## Shared readers and writers -/

/-- The last segment of a constructor's printed name: `staleVersion` for
`Hub.Upload.Refusal.staleVersion`. -/
def ctorName {α : Type} [Repr α] (value : α) : String :=
  ((reprStr value).splitOn ".").getLast?.getD ""

/-- A step's verdict: accepted, or refused with the model's reason. -/
def verdictJson {ε : Type} (name : ε → String) : Except ε Unit → Json
  | .ok () => Json.mkObj [("accepted", Json.bool true)]
  | .error why => Json.mkObj [("accepted", Json.bool false), ("reason", Json.str (name why))]

/-- The timing an input names, defaulting to the deployed constants. -/
def parseTiming (j : Json) : Timing :=
  let t := fieldOr Json j "timing" Json.null
  let d := Timing.standard
  { grantLifetime := fieldOr Nat t "grantLifetime" d.grantLifetime
    skew := fieldOr Nat t "skew" d.skew
    reapGrace := fieldOr Nat t "reapGrace" d.reapGrace
    permitLifetime := fieldOr Nat t "permitLifetime" d.permitLifetime
    clockClamp := fieldOr Nat t "clockClamp" d.clockClamp
    transport := fieldOr Nat t "transport" d.transport
    abandonedGrace := fieldOr Nat t "abandonedGrace" d.abandonedGrace
    replayGrace := fieldOr Nat t "replayGrace" d.replayGrace
    retryDelay := fieldOr Nat t "retryDelay" d.retryDelay
    receiptLag := fieldOr Nat t "receiptLag" d.receiptLag }

/-- Bytes: `{"digest": N, "size": N}`. -/
def parseBody (j : Json) : Body :=
  ⟨nat j "digest", nat j "size"⟩

/-- Bytes as JSON. -/
def bodyJson (b : Body) : Json :=
  Json.mkObj [("digest", b.digest), ("size", b.size)]

/-- The `state` column for a phase. -/
def phaseName : Phase → String
  | .admitted => "admitted"
  | .stagedVerified => "staged_verified"
  | .promoting => "promoting"
  | .committed => "committed"
  | .abortPending => "abort_pending"
  | .abortUnknown => "abort_unknown"
  | .aborted => "aborted"

/-- The `quota_state` column. -/
def quotaName : Quota → String
  | .reserved => "reserved"
  | .committed => "committed"
  | .released => "released"

/-- A session row as JSON, named after `direct_upload_sessions` and the
accounting rows its transactions write. -/
def rowJson (r : Row) : Json :=
  Json.mkObj
    [("state", phaseName r.phase),
     ("resource_version", r.version),
     ("pins", r.pins),
     ("declared", bodyJson r.declared),
     ("expires_at", r.expiresAt),
     ("completion_intent", Json.bool r.frozen),
     ("promote_by", optJson (fun (n : Nat) => (n : Json)) r.promoteBy),
     ("completion_receipt",
       optJson (fun (p : Nat × Nat) => Json.mkObj [("incarnation", p.1), ("upload", p.2)]) r.final),
     ("quota_state", quotaName r.quota),
     ("active_slot", Json.bool r.slot)]

/-- One row transition. -/
def parseOp (j : Json) : Except String Op := do
  let op ← field String j "op"
  let expected := nat j "expected"
  match op with
  | "freeze" => return .freeze expected (nat j "current") (nat j "now")
  | "stageVerified" => return .stageVerified expected (nat j "current") (nat j "now")
  | "permit" => return .permit expected (nat j "current") (nat j "now")
  | "commit" => return .commit expected (nat j "incarnation") (nat j "upload")
  | "rollback" => return .rollback expected
  | "abort" => return .abort expected
  | "reapClaim" => return .reapClaim expected (nat j "now")
  | "markUnknown" => return .markUnknown expected
  | "abortSettled" => return .abortSettled expected
  | other => throw s!"unknown row transition: {other}"

/-- The row an admission inserts: `{"declared": BODY, "pins": N, "expiresAt": N}`. -/
def parseAdmission (j : Json) : Row :=
  Row.admit (parseBody (fieldOr Json j "declared" Json.null)) (nat j "pins") (nat j "expiresAt")

/-! ## `upload-session`

```text
input:  {"model": "target" | "current",
         "timing": {...},
         "row": {"declared": {"digest": N, "size": N}, "pins": N, "expiresAt": N},
         "steps": [OP, ...]}
OP:     {"op": "freeze" | "stageVerified" | "permit", "expected": N, "current": N, "now": N}
      | {"op": "commit", "expected": N, "incarnation": N, "upload": N}
      | {"op": "rollback" | "abort" | "markUnknown" | "abortSettled", "expected": N}
      | {"op": "reapClaim", "expected": N, "now": N}
output: {"steps": [{"accepted": true, "state": S, "resource_version": N}
                   | {"accepted": false, "reason": S}, ...],
         "row": ROW}
ROW:    {"state": S, "resource_version": N, "pins": N, "declared": BODY, "expires_at": N,
         "completion_intent": B, "promote_by": N | null,
         "completion_receipt": {"incarnation": N, "upload": N} | null,
         "quota_state": S, "active_slot": B}
```

Replays transitions of one session row from its admission. `expected` is the
`resource_version` the author read, `current` the live value of the pinned
authority, `now` the author's clock. With `"model": "target"` (the default)
the row is `Hub.Upload.Row` and reasons are `staleVersion`, `terminal`,
`promotionInFlight`, `wrongPhase`, `alreadyFrozen`, `notFrozen`,
`pinsChanged`, `expired`, and `notDue`. With `"model": "current"` the row is
`Hub.Upload.Current`, today's code, which has no latch; its only reason is
`refused`. The cross-store evidence a transition needs is not checked here;
`upload-complete` checks it. -/

namespace Session

/-- One replayed transition of the specified row. -/
def stepTarget (tm : Timing) (r : Row) (op : Op) : Json × Row :=
  match r.check tm op with
  | .ok () =>
    let next := r.after tm op
    (Json.mkObj [("accepted", Json.bool true), ("state", phaseName next.phase),
      ("resource_version", next.version)], next)
  | .error why =>
    (Json.mkObj [("accepted", Json.bool false), ("reason", ctorName why)], r)

/-- One replayed transition of today's row. -/
def stepCurrent (tm : Timing) (r : Row) (op : Op) : Json × Row :=
  if Current.Can tm r op then
    let next := Current.after tm r op
    (Json.mkObj [("accepted", Json.bool true), ("state", phaseName next.phase),
      ("resource_version", next.version)], next)
  else (Json.mkObj [("accepted", Json.bool false), ("reason", "refused")], r)

/-- Replays transitions with one of the two steppers. -/
def replay (step : Row → Op → Json × Row) : Row → List Op → List Json × Row
  | r, [] => ([], r)
  | r, op :: rest =>
    let (verdict, next) := step r op
    let (verdicts, last) := replay step next rest
    (verdict :: verdicts, last)

/-- Replays row transitions. -/
def run (j : Json) : Except String Json := do
  let tm := parseTiming j
  let ops ← (items j "steps").mapM parseOp
  let start := parseAdmission (fieldOr Json j "row" Json.null)
  let step := if fieldOr String j "model" "target" == "current" then stepCurrent tm else stepTarget tm
  let (verdicts, final) := replay step start ops
  return Json.mkObj [("steps", Json.arr verdicts.toArray), ("row", rowJson final)]

end Session

/-! ## `upload-journal`

```text
input:  {"timing": {...}, "turns": [TURN, ...]}
TURN:   {"now": N, "op": "admit", "expiresAt": N}
      | {"now": N, "op": "begin", "effect": N, "read": B, "side": "completion" | "abort",
         "nonce": N}
      | {"now": N, "op": "finish", "effect": N, "nonce": N, "receipt": N}
      | {"now": N, "op": "register", "part": N, "checksum": N, "length": N}
      | {"now": N, "op": "report", "part": N, "etag": N}
      | {"now": N, "op": "freeze", "manifest": [N, ...]}
      | {"now": N, "op": "retainAbort", "request": N}
      | {"now": N, "op": "markSettled", "committed": B}
output: {"turns": [{"accepted": true} | {"accepted": false, "reason": S}, ...],
         "journal": {"admission/v1": N | null, "complete/v1": [N, ...] | null,
                     "abort/v1": N | null, "settled": "committed" | "aborted" | null,
                     "busy": N | null, "clock-floor/v1": N | null, "cleanup-at/v1": N | null,
                     "effect/v1": [{"effect": N, "read": B, "pending": N | null,
                                    "terminal": N | null, "attempts": N}, ...],
                     "part/v1": [{"part": N, "checksum": N, "length": N,
                                  "observed": N | null}, ...]}}
```

Replays turns of one upload journal (`Hub.Upload.Journal`) from empty
storage. `now` is the journal's own clock at the turn. The ledger entries
and parts printed are those the input names, in order of first mention.
Reasons are the constructors of `Hub.Upload.Journal.Refusal`:
`clockRegressed`, `admissionAbsent`, `admissionChanged`, `originalDiffers`,
`outcomeUnknown`, `effectBusy`, `alreadySettled`, `sideClosed`,
`attemptDiffers`, `frozen`, `abortRetained`, `contentChanged`, `noGrant`,
`reportChanged`, `manifestMismatch`, `completeChanged`, `abortChanged`,
`alreadyCompleted`, `outcomeChanged`, `markerMismatch`. -/

namespace Journal

open Hub.Upload.Journal

/-- One turn of the input. -/
def parseTurn (j : Json) : Except String Turn := do
  let op ← field String j "op"
  let now := nat j "now"
  match op with
  | "admit" => return ⟨now, .admit (nat j "expiresAt")⟩
  | "begin" =>
    let side ← match fieldOr String j "side" "completion" with
      | "completion" => pure Side.completion
      | "abort" => pure Side.abort
      | other => throw s!"unknown side: {other}"
    return ⟨now, .begin (nat j "effect") (flag j "read") side (nat j "nonce")⟩
  | "finish" => return ⟨now, .finish (nat j "effect") (nat j "nonce") (nat j "receipt")⟩
  | "register" => return ⟨now, .register (nat j "part") (nat j "checksum") (nat j "length")⟩
  | "report" => return ⟨now, .report (nat j "part") (nat j "etag")⟩
  | "freeze" => return ⟨now, .freeze (fieldOr (List Nat) j "manifest" [])⟩
  | "retainAbort" => return ⟨now, .retainAbort (nat j "request")⟩
  | "markSettled" => return ⟨now, .markSettled (flag j "committed")⟩
  | other => throw s!"unknown journal turn: {other}"

/-- The ledger entry a turn names. -/
def effectOf : Turn → Option Nat
  | ⟨_, .begin op _ _ _⟩ => some op
  | ⟨_, .finish op _ _⟩ => some op
  | _ => none

/-- The part a turn names. -/
def partOf : Turn → Option Nat
  | ⟨_, .register part _ _⟩ => some part
  | ⟨_, .report part _⟩ => some part
  | _ => none

/-- An optional number as JSON. -/
def natOpt : Option Nat → Json :=
  optJson fun (n : Nat) => (n : Json)

/-- The journal's storage as JSON, for the named entries and parts. -/
def stateJson (s : Hub.Upload.Journal.State) (effects parts : List Nat) : Json :=
  Json.mkObj
    [("admission/v1", natOpt s.admitted),
     ("complete/v1", optJson (listJson fun (n : Nat) => (n : Json)) s.complete),
     ("abort/v1", natOpt s.abort),
     ("settled", optJson (fun (b : Bool) => Json.str (if b then "committed" else "aborted"))
       s.outcome),
     ("busy", natOpt s.busy),
     ("clock-floor/v1", natOpt s.clockFloor),
     ("cleanup-at/v1", natOpt s.cleanupAt),
     ("effect/v1", Json.arr (effects.filterMap fun op =>
       (s.effects op).map fun e =>
         Json.mkObj [("effect", op), ("read", Json.bool e.read), ("pending", natOpt e.pending),
           ("terminal", natOpt e.terminal), ("attempts", e.attempts)]).toArray),
     ("part/v1", Json.arr (parts.filterMap fun part =>
       (s.parts part).map fun p =>
         Json.mkObj [("part", part), ("checksum", p.checksum), ("length", p.length),
           ("observed", natOpt p.observed)]).toArray)]

/-- Replays journal turns. -/
def run (j : Json) : Except String Json := do
  let tm := parseTiming j
  let turns ← (items j "turns").mapM parseTurn
  let (verdicts, final) := Hub.Upload.Journal.run tm .init turns
  return Json.mkObj
    [("turns", listJson (verdictJson (ctorName (α := Hub.Upload.Journal.Refusal))) verdicts),
     ("journal", stateJson final (turns.filterMap effectOf).eraseDups
       (turns.filterMap partOf).eraseDups)]

end Journal

/-! ## `upload-complete`

```text
input:  {"timing": {...}, "steps": [STEP, ...]}
STEP:   {"op": "admit", "session": N, "declared": BODY, "pins": N, "expiresAt": N, "now": N}
      | {"op": "sql", "session": N, "transition": OP}          (OP as in `upload-session`)
      | {"op": "upload", "session": N, "content": BODY}
      | {"op": "recordLeak", "session": N, "size": N}
      | {"op": S, "session": N}      S: freezeJ closeBegin closeLand closeDrop closeFinish
                                        closeGiveUp verify reserve ack release retainAbortJ
                                        cleanBegin cleanLand cleanDrop cleanFinish cleanGiveUp
                                        markSettled deleteJournal
      | {"op": "guard", "event": GUARD}
GUARD:  {"op": "begin", "promote": N, "kind": KIND}     (the promotion of session N)
      | {"op": "begin", "id": N, "kind": KIND}          (any operation; odd ids are legacy)
      | {"op": "land" | "drop", "attempt": N}
      | {"op": "advance", "elapsed": N}
      | {"op": "finish" | "release" | "retire", "id": N} | {"op": ..., "promote": N}
      | {"op": "dispatch" | "acknowledge" | "crash" | "settle"}
KIND:   {"put": BODY} | {"delete": N}
BODY:   {"digest": N, "size": N}
output: {"steps": [{"accepted": true} | {"accepted": false, "reason": S}, ...],
         "final_key": {"owner": N | null, "incarnation": N, "now": N,
                       "object": {"digest": N, "size": N, "upload": N, "stamp": N} | null,
                       "pending": {"id": N, "kind": KIND, "attempt": N,
                                   "dispatched": N | null} | null},
         "sessions": [{"session": N,
                       "direct_upload_sessions": ROW | null,
                       "staging": {"state": "open" | "closed" | "removed",
                                   "content": BODY | null},
                       "journal": {"complete/v1": B, "abort/v1": B, "close-stage": S,
                                   "verify-stage": BODY | null, "abort-stage": S,
                                   "leak": N | null, "settled": S | null, "deleted": B},
                       "in_flight": {"close": B, "abort": B},
                       "guard": {"book_closed": B, "promotion_dispatches": N,
                                 "promotion_receipt": {"kind": KIND, "result": RESULT,
                                                       "released": N | null} | null}}, ...]}
RESULT: {"stored": {"incarnation": N, "upload": N}} | {"deleted": N} | "notPerformed"
```

Replays steps of the whole protocol around one final key
(`Hub.Upload.Complete`) from the empty state. Each step is one write to one
store, so a crash is simply the absence of further steps by that actor, and a
replay of Complete is the same steps offered again. The sessions printed are
those the input names. Reasons are the constructors of `Hub.Upload.Denial`;
a refusal by the session row is printed as the row's own reason (as in
`upload-session`), and a refusal by the final key's guard as `guard:` followed
by the reason of `Hub.Effect.Refusal`. A guard step the reservation does not
permit is refused as `keyReserved`, and a row transition whose cross-store
evidence is absent as `evidenceMissing`. -/

namespace Complete

open Hub.Effect (Kind)

/-- `{"put": BODY}` or `{"delete": N}`. -/
def parseKind (j : Json) : Except String Kind :=
  match fieldOpt Json j "put", fieldOpt Nat j "delete" with
  | some body, _ => pure (.put (parseBody body))
  | none, some reviewed => pure (.delete reviewed)
  | none, none => throw "a kind is {\"put\": BODY} or {\"delete\": N}"

/-- The operation a guard step names: `promote` for a session's promotion,
or `id`. -/
def parseOpId (j : Json) : Nat :=
  match fieldOpt Nat j "promote" with
  | some session => promoteOp session
  | none => nat j "id"

/-- One step of the final key's guard. -/
def parseGuard (j : Json) : Except String Hub.Effect.Event := do
  let op ← field String j "op"
  match op with
  | "begin" => return .begin (parseOpId j) (← parseKind (fieldOr Json j "kind" Json.null))
  | "dispatch" => return .dispatch
  | "land" => return .land (nat j "attempt")
  | "drop" => return .drop (nat j "attempt")
  | "acknowledge" => return .acknowledge
  | "crash" => return .crash
  | "settle" => return .settle
  | "advance" => return .advance (nat j "elapsed")
  | "finish" => return .finish (parseOpId j)
  | "release" => return .release (parseOpId j)
  | "retire" => return .retire (parseOpId j)
  | other => throw s!"unknown guard step: {other}"

/-- One step of the protocol. -/
def parseStep (j : Json) : Except String Event := do
  let op ← field String j "op"
  let i := nat j "session"
  match op with
  | "admit" =>
    return .admit i (parseBody (fieldOr Json j "declared" Json.null)) (nat j "pins")
      (nat j "expiresAt") (nat j "now")
  | "sql" => return .sql i (← parseOp (fieldOr Json j "transition" Json.null))
  | "upload" => return .upload i (parseBody (fieldOr Json j "content" Json.null))
  | "recordLeak" => return .recordLeak i (nat j "size")
  | "guard" => return .guard (← parseGuard (fieldOr Json j "event" Json.null))
  | "freezeJ" => return .freezeJ i
  | "closeBegin" => return .closeBegin i
  | "closeLand" => return .closeLand i
  | "closeDrop" => return .closeDrop i
  | "closeFinish" => return .closeFinish i
  | "closeGiveUp" => return .closeGiveUp i
  | "verify" => return .verify i
  | "reserve" => return .reserve i
  | "ack" => return .ack i
  | "release" => return .release i
  | "retainAbortJ" => return .retainAbortJ i
  | "cleanBegin" => return .cleanBegin i
  | "cleanLand" => return .cleanLand i
  | "cleanDrop" => return .cleanDrop i
  | "cleanFinish" => return .cleanFinish i
  | "cleanGiveUp" => return .cleanGiveUp i
  | "markSettled" => return .markSettled i
  | "deleteJournal" => return .deleteJournal i
  | other => throw s!"unknown step: {other}"

/-- The session a step names, if it names one. -/
def sessionOf : Event → Option Nat
  | .admit i _ _ _ _ | .sql i _ | .upload i _ | .freezeJ i | .closeBegin i | .closeLand i
  | .closeDrop i | .closeFinish i | .closeGiveUp i | .verify i | .reserve i | .ack i
  | .release i | .retainAbortJ i | .cleanBegin i | .cleanLand i | .cleanDrop i
  | .cleanFinish i | .cleanGiveUp i | .recordLeak i _ | .markSettled i | .deleteJournal i =>
    some i
  | .guard _ => none

/-- The name of a refusal. -/
def denialName : Denial → String
  | .row why => ctorName why
  | .guard why => "guard:" ++ ctorName why
  | other => ctorName other

/-- A guard operation's kind as JSON. -/
def kindJson : Kind → Json
  | .put body => Json.mkObj [("put", bodyJson body)]
  | .delete reviewed => Json.mkObj [("delete", reviewed)]

/-- A recorded result as JSON. -/
def resultJson : Hub.Effect.Result → Json
  | .stored incarnation upload =>
    Json.mkObj [("stored", Json.mkObj [("incarnation", incarnation), ("upload", upload)])]
  | .deleted incarnation => Json.mkObj [("deleted", incarnation)]
  | .notPerformed => "notPerformed"

/-- An optional number as JSON. -/
def natOpt : Option Nat → Json :=
  optJson fun (n : Nat) => (n : Json)

/-- A staging effect's ledger state. -/
def effName : Eff → String
  | .idle => "idle"
  | .pending => "pending"
  | .done => "done"

/-- The staging object as JSON. -/
def stageJson : Stage → Json
  | .open content => Json.mkObj [("state", "open"), ("content", bodyJson content)]
  | .closed content => Json.mkObj [("state", "closed"), ("content", bodyJson content)]
  | .removed => Json.mkObj [("state", "removed"), ("content", Json.null)]

/-- One session across the stores as JSON. -/
def sessionJson (s : State) (i : Nat) : Json :=
  let x := s.sess i
  Json.mkObj
    [("session", i),
     ("direct_upload_sessions", optJson rowJson x.row),
     ("staging", stageJson x.stage),
     ("journal", Json.mkObj
       [("complete/v1", Json.bool x.frozenJ),
        ("abort/v1", Json.bool x.abortJ),
        ("close-stage", effName x.close),
        ("verify-stage", optJson bodyJson x.verified),
        ("abort-stage", effName x.clean),
        ("leak", natOpt x.leak),
        ("settled", optJson (fun (b : Bool) => Json.str (if b then "committed" else "aborted"))
          x.settledJ),
        ("deleted", Json.bool x.deletedJ)]),
     ("in_flight", Json.mkObj
       [("close", Json.bool x.closeFlight), ("abort", Json.bool x.cleanFlight)]),
     ("guard", Json.mkObj
       [("book_closed", Json.bool (s.barred i)),
        ("promotion_dispatches", s.guard.runs (promoteOp i)),
        ("promotion_receipt", optJson (fun (rc : Hub.Effect.Receipt) =>
          Json.mkObj [("kind", kindJson rc.kind), ("result", resultJson rc.result),
            ("released", natOpt rc.released)]) (s.guard.receipts (promoteOp i)))])]

/-- The final key and its guard as JSON. -/
def keyJson (s : State) : Json :=
  Json.mkObj
    [("owner", natOpt s.owner),
     ("incarnation", s.guard.incarnation),
     ("now", s.guard.now),
     ("object", optJson (fun (o : Hub.Store.Object) =>
       Json.mkObj [("digest", o.digest), ("size", o.size), ("upload", o.upload),
         ("stamp", o.stamp)]) s.guard.object),
     ("pending", optJson (fun (p : Hub.Effect.Intent) =>
       Json.mkObj [("id", p.id), ("kind", kindJson p.kind), ("attempt", p.attempt),
         ("dispatched", natOpt p.dispatched)]) s.guard.pending)]

/-- Replays steps of the protocol. -/
def run (j : Json) : Except String Json := do
  let cfg : Config := ⟨parseTiming j, Hub.Effect.Timing.standard⟩
  let events ← (items j "steps").mapM parseStep
  let (verdicts, final) := Hub.Upload.run cfg .init events
  let sessions := (events.filterMap sessionOf).eraseDups
  return Json.mkObj
    [("steps", listJson (verdictJson denialName) verdicts),
     ("final_key", keyJson final),
     ("sessions", Json.arr (sessions.map (sessionJson final)).toArray)]

end Complete

/-! ## `upload-reaper`

```text
input:  {"timing": {...}, "budget": N,
         "sessions": [{"session": N, "admit": {"declared": BODY, "pins": N, "expiresAt": N},
                       "history": [OP, ...]}, ...],
         "steps": [STEP, ...]}
STEP:   {"op": "sweep", "replica": S, "now": N}
      | {"op": "claim", "session": N, "expected": N, "now": N}
      | {"op": "finalize", "session": N, "expected": N, "disposed": B, "released": B}
      | {"op": "row", "session": N, "transition": OP}
output: {"steps": [{"sweep": {"replica": S, "candidates": [N, ...], "visited": [N, ...],
                              "cursor": N}}
                   | {"accepted": true} | {"accepted": false, "reason": S}, ...],
         "cursors": [{"replica": S, "cursor": N}, ...],
         "sessions": [{"session": N, "row": ROW}, ...]}
```

Replays the reaper (`Hub.Upload.Reaper`) over a session table. Each session
starts from its admission and takes the `history` transitions, which must
all be accepted by the row (`Hub.Upload.Row.replay`; refused ones are
skipped). `budget` is the number of candidates one sweep inspects, default
2. A `sweep` lists the candidates at the replica's clock in table order,
inspects the first `budget` of the ring that starts after the replica's
cursor, and advances the cursor; it changes no row. `claim` is phase one,
`finalize` phase two with what the journal and the guard report, and `row` is
any other actor's transition. Reasons are `noSession`, `cleanupOwed`,
`reservationHeld`, `needsEvidence`, or the row's own reason. -/

namespace Reaper

open Hub.Upload.Reaper

/-- A step of the input: a sweep by a replica, or a step on the table. -/
inductive Input where
  /-- One bounded sweep by a replica at its clock. -/
  | sweep (replica : String) (now : Nat)
  /-- A step on the session table. -/
  | table (e : Hub.Upload.Reaper.Event)

/-- One step of the input. -/
def parseStep (j : Json) : Except String Input := do
  let op ← field String j "op"
  let id := nat j "session"
  match op with
  | "sweep" => return .sweep (← field String j "replica") (nat j "now")
  | "claim" => return .table (.claim id (nat j "expected") (nat j "now"))
  | "finalize" =>
    return .table (.finalize id (nat j "expected") (flag j "disposed") (flag j "released"))
  | "row" => return .table (.other id (← parseOp (fieldOr Json j "transition" Json.null)))
  | other => throw s!"unknown reaper step: {other}"

/-- One session of the input: its identifier and its row after its history. -/
def parseSession (tm : Timing) (j : Json) : Except String (Nat × Row) := do
  let history ← (items j "history").mapM parseOp
  let start := parseAdmission (fieldOr Json j "admit" Json.null)
  return (nat j "session", (start.replay tm history).2)

/-- The name of a refusal. -/
def denialName : Hub.Upload.Reaper.Denial → String
  | .row why => ctorName why
  | other => ctorName other

/-- A replica's cursor, zero if it has none. -/
def cursorOf (cursors : List (String × Nat)) (replica : String) : Nat :=
  (cursors.lookup replica).getD 0

/-- Replays the steps, carrying the table and each replica's cursor. -/
def replay (tm : Timing) (budget : Nat) :
    Hub.Upload.Reaper.State → List (String × Nat) → List Input →
      List Json × Hub.Upload.Reaper.State × List (String × Nat)
  | s, cursors, [] => ([], s, cursors)
  | s, cursors, .sweep replica now :: rest =>
    let listed := candidates tm now s
    let cursor := cursorOf cursors replica
    let seen := visited budget (ring cursor listed)
    let next := nextCursor budget cursor listed
    let (out, final) :=
      replay tm budget s ((replica, next) :: cursors.filter (·.1 != replica)) rest
    (Json.mkObj [("sweep", Json.mkObj
        [("replica", replica),
         ("candidates", listJson (fun (n : Nat) => (n : Json)) listed),
         ("visited", listJson (fun (n : Nat) => (n : Json)) seen),
         ("cursor", next)])] :: out, final)
  | s, cursors, .table e :: rest =>
    match check tm s e with
    | .ok () =>
      let (out, final) := replay tm budget (apply tm s e) cursors rest
      (verdictJson denialName (.ok ()) :: out, final)
    | .error why =>
      let (out, final) := replay tm budget s cursors rest
      (verdictJson denialName (.error why) :: out, final)

/-- Replays reaper sweeps and steps. -/
def run (j : Json) : Except String Json := do
  let tm := parseTiming j
  let sessions ← (items j "sessions").mapM (parseSession tm)
  let steps ← (items j "steps").mapM parseStep
  let start : Hub.Upload.Reaper.State := ⟨sessions.map (·.1), fun id => sessions.lookup id⟩
  let (out, final, cursors) := replay tm (fieldOr Nat j "budget" 2) start [] steps
  return Json.mkObj
    [("steps", Json.arr out.toArray),
     ("cursors", Json.arr (cursors.reverse.map fun (replica, cursor) =>
       Json.mkObj [("replica", replica), ("cursor", cursor)]).toArray),
     ("sessions", Json.arr (final.ids.filterMap fun id =>
       (final.row id).map fun r => Json.mkObj [("session", id), ("row", rowJson r)]).toArray)]

end Reaper

/-! ## `upload-cleanup`

```text
input:  {"timing": {...}, "now": N, "cleanupAt": N | null, "admissionExpiresAt": N | null,
         "journal": {"settled": B, "pendingEffects": N}}
output: {"deadline": N | null,
         "current": ACTION, "specified": ACTION, "admissible": B,
         "deadlines": {"abandoned": N | null, "terminal": N, "abort": N | null}}
ACTION: {"action": "ignore"} | {"action": "reschedule", "delaySeconds": N}
      | {"action": "deleteAll"}
```

Evaluates one firing of a journal's cleanup alarm (`Hub.Upload.Cleanup`).
`now` is the journal's clock, `cleanupAt` the stored `cleanup-at/v1` and
`admissionExpiresAt` the stored admission's expiry, either of which may be
absent. `current` is `evaluateCleanupAlarm`, the deadline arithmetic alone;
`specified` is `decideCleanup`, which deletes only when the journal's own
facts make deletion admissible. `journal` defaults to unsettled with nothing
pending. `deadlines` are the values the three storing steps would write at
`now`: admission, settlement, and the first abort marker. -/

namespace Cleanup

/-- An alarm action as JSON. -/
def actionJson : AlarmAction → Json
  | .ignore => Json.mkObj [("action", "ignore")]
  | .reschedule delay => Json.mkObj [("action", "reschedule"), ("delaySeconds", delay)]
  | .deleteAll => Json.mkObj [("action", "deleteAll")]

/-- An optional number as JSON. -/
def natOpt : Option Nat → Json :=
  optJson fun (n : Nat) => (n : Json)

/-- Evaluates one alarm. -/
def run (j : Json) : Except String Json := do
  let tm := parseTiming j
  let now := nat j "now"
  let cleanupAt := fieldOpt Nat j "cleanupAt"
  let expires := fieldOpt Nat j "admissionExpiresAt"
  let journal := fieldOr Json j "journal" Json.null
  let facts : JournalFacts := ⟨flag journal "settled", nat journal "pendingEffects"⟩
  return Json.mkObj
    [("deadline", natOpt (cleanupDeadline tm cleanupAt expires)),
     ("current", actionJson (evaluateCleanupAlarm tm now cleanupAt expires)),
     ("specified", actionJson (decideCleanup tm now cleanupAt expires facts)),
     ("admissible", Json.bool facts.admissible),
     ("deadlines", Json.mkObj
       [("abandoned", natOpt (expires.map (abandonedCleanupAt tm))),
        ("terminal", terminalCleanupAt tm now),
        ("abort", natOpt (expires.map fun e => abortCleanupAt tm e now))])]

end Cleanup

/-- The commands this module adds to `hub-model`. -/
def commands : List Reference.Command :=
  [("upload-session", Session.run),
   ("upload-journal", Journal.run),
   ("upload-complete", Complete.run),
   ("upload-reaper", Reaper.run),
   ("upload-cleanup", Cleanup.run)]

end Reference.Upload
