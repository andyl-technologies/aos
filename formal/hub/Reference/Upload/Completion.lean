import Hub.Upload.Fairness
import Hub.Upload.Runtimes
import Reference.Upload.Core

/-!
# Reference commands: direct uploads, the completing protocols

`upload-token`, `upload-restore`, `upload-staging`, and `upload-cursor`.
They replay the protocols that complete `Hub.Upload.Complete`: the promotion
permission as a signed token, a database restore, the staging upload's
lifecycle, and the reaper's cursor under arrivals. As in
`Reference.Upload.Core`, each replays steps through the model's own `check`
and `apply`, prints a verdict per step, and then a projection of the final
state. A refused step changes nothing and the replay continues.
-/

open Lean

namespace Reference.Upload

open Hub.Upload
open Hub.Store (Body)

/-- The refusal of a step, or acceptance, from a replay that records
`none` for an accepted step. -/
def outcomeJson {ε : Type} [Repr ε] : Option ε → Json
  | none => Json.mkObj [("accepted", Json.bool true)]
  | some why => Json.mkObj [("accepted", Json.bool false), ("reason", Json.str (ctorName why))]

/-- The constructor name at the head of a printed value: `admit` for
`Hub.Upload.Restore.Event.admit 7`. -/
def headName {α : Type} [Repr α] (value : α) : String :=
  let head := ((reprStr value).splitOn " ").head?.getD ""
  (head.splitOn ".").getLast?.getD ""

/-! ## `upload-token`

```text
input:  {"timing": {...}, "key": N, "unforgeable": B, "steps": [STEP, ...]}
STEP:   any step of `upload-complete`
      | {"op": "reissue", "session": N, "now": N}
      | {"op": "foreign", "token": TOKEN}
      | {"op": "promote", "token": TOKEN}
TOKEN:  {"session": N, "version": N, "key": N, "body": BODY, "expires": N}
output: {"steps": [{"accepted": true} | {"accepted": false, "reason": S}, ...],
         "issued": [TOKEN, ...],
         "final_key": as in `upload-complete`,
         "sessions": [as in `upload-complete`, with "recorded_token": TOKEN | null, ...]}
```

Replays `Hub.Upload.Token` from the empty state. `key` is the final key
(default 0) and `unforgeable` the signature scheme (default true). A `permit`
transition signs a token, which appears in `issued`, newest first. A guard
`begin` of a promotion is refused as `needsToken`: a promotion begins only by
`promote`. Reasons of `promote` are `forged`, `wrongKey`, `notReserved`,
`replayed`, `expired`, or `guard:` and the guard's own reason; every other
reason is as in `upload-complete`. -/

namespace Token

open Hub.Upload.Token

/-- A token: `{"session": N, "version": N, "key": N, "body": BODY, "expires": N}`. -/
def parseToken (j : Json) : Hub.Upload.Token.Token :=
  ⟨nat j "session", nat j "version", nat j "key", parseBody (fieldOr Json j "body" Json.null),
    nat j "expires"⟩

/-- A token as JSON. -/
def tokenJson (tok : Hub.Upload.Token.Token) : Json :=
  Json.mkObj
    [("session", tok.session), ("version", tok.version), ("key", tok.key),
     ("body", bodyJson tok.body), ("expires", tok.expires)]

/-- One step of the token protocol. -/
def parseStep (j : Json) : Except String Hub.Upload.Token.Event := do
  let op ← field String j "op"
  match op with
  | "reissue" => return .reissue (nat j "session") (nat j "now")
  | "foreign" => return .foreign (parseToken (fieldOr Json j "token" Json.null))
  | "promote" => return .promote (parseToken (fieldOr Json j "token" Json.null))
  | _ => return .step (← Complete.parseStep j)

/-- The session a step names, if it names one. -/
def sessionOf : Hub.Upload.Token.Event → Option Nat
  | .step e => Complete.sessionOf e
  | .reissue i _ => some i
  | .foreign _ => none
  | .promote tok => some tok.session

/-- The name of a refusal. -/
def refusalName : Hub.Upload.Token.Refusal → String
  | .base why => Complete.denialName why
  | .guard why => "guard:" ++ ctorName why
  | other => ctorName other

/-- One session as `upload-complete` prints it, with its recorded token. -/
def sessionJson (s : Hub.Upload.Token.State) (i : Nat) : Json :=
  (Complete.sessionJson s.base i).setObjVal! "recorded_token" (optJson tokenJson (s.recorded i))

/-- Replays steps of the token protocol. -/
def run (j : Json) : Except String Json := do
  let su : Setup :=
    ⟨⟨parseTiming j, Hub.Effect.Timing.standard⟩, nat j "key", fieldOr Bool j "unforgeable" true⟩
  let events ← (items j "steps").mapM parseStep
  let (verdicts, final) := Hub.Upload.Token.run su .init events
  let sessions := (events.filterMap sessionOf).eraseDups
  return Json.mkObj
    [("steps", listJson (verdictJson refusalName) verdicts),
     ("issued", listJson tokenJson final.issued),
     ("final_key", Complete.keyJson final.base),
     ("sessions", Json.arr (sessions.map (sessionJson final)).toArray)]

end Token

/-! ## `upload-restore`

```text
input:  {"steps": [STEP, ...], "reconcile": B}
STEP:   {"op": "admit" | "promote", "body": N}
      | {"op": "restore", "index": N}
      | {"op": S}      S: verify reserve permit land fail commit ack abort rollback release
                          orphan abortSettled markSettled snapshot
      | {"op": "rowOnlyRelease"}
output: {"steps": [{"accepted": true} | {"accepted": false, "reason": S}, ...],
         "state": STATE, "next": S | null, "rank": N,
         "reconciled": {"steps": [S, ...], "state": STATE}}       (only with "reconcile")
STATE:  {"direct_upload_sessions": {"state": S, "body": N} | null,
         "guard": {"book": S, "body": N | null, "holds_reservation": B},
         "final_key": N | null, "tokens": [N, ...], "settled": S | null,
         "backups": [{"state": S, "body": N} | null, ...]}
```

Replays `Hub.Upload.Restore` from the empty state. `restore` replaces the row
with the backup at `index` (backups are numbered from 0 in the order
`snapshot` took them) and leaves everything else as it is. `next` is the
reconciler's step in the final state and `rank` its bound on the steps
remaining; with `"reconcile": true` the reconciler's steps are then taken
until it has none, and listed. `rowOnlyRelease` is not a step of the
protocol: it is the release rule of `Hub.Upload.Complete`, which reads only
the row, offered so that a vector can show what it does after a restore. It
is reported as accepted when that rule accepts it. -/

namespace Restore

open Hub.Upload.Restore

/-- One step of a replay: a step of the protocol, or the row-only release. -/
inductive Input where
  /-- A step of the protocol. -/
  | event (e : Hub.Upload.Restore.Event)
  /-- The release rule that reads only the row. -/
  | rowOnlyRelease

/-- One step of the restore protocol. -/
def parseStep (j : Json) : Except String Input := do
  let op ← field String j "op"
  match op with
  | "admit" => return .event (.admit (nat j "body"))
  | "verify" => return .event .verify
  | "reserve" => return .event .reserve
  | "permit" => return .event .permit
  | "promote" => return .event (.promote (nat j "body"))
  | "land" => return .event .land
  | "fail" => return .event .fail
  | "commit" => return .event .commit
  | "ack" => return .event .ack
  | "abort" => return .event .abort
  | "rollback" => return .event .rollback
  | "release" => return .event .release
  | "orphan" => return .event .orphan
  | "abortSettled" => return .event .abortSettled
  | "markSettled" => return .event .markSettled
  | "snapshot" => return .event .snapshot
  | "restore" => return .event (.restore (nat j "index"))
  | "rowOnlyRelease" => return .rowOnlyRelease
  | other => throw s!"unknown step: {other}"

/-- A step's name. -/
def eventName (e : Hub.Upload.Restore.Event) : String :=
  headName e

/-- A row as JSON. -/
def rowJson (r : Hub.Upload.Restore.Row) : Json :=
  Json.mkObj [("state", Json.str (ctorName r.phase)), ("body", r.body)]

/-- The book's name without its body. -/
def bookName : Book → String
  | .unopened => "unopened"
  | .reserved => "reserved"
  | .pending _ => "pending"
  | .stored _ => "stored"
  | .refused => "refused"
  | .closedCommitted _ => "closedCommitted"
  | .closedAborted => "closedAborted"

/-- An optional number as JSON. -/
def natOpt : Option Nat → Json :=
  optJson fun (n : Nat) => (n : Json)

/-- The state as JSON. -/
def stateJson (s : Hub.Upload.Restore.State) : Json :=
  Json.mkObj
    [("direct_upload_sessions", optJson rowJson s.row),
     ("guard", Json.mkObj
       [("book", Json.str (bookName s.book)), ("body", natOpt s.book.named),
        ("holds_reservation", Json.bool s.book.holds)]),
     ("final_key", natOpt s.object),
     ("tokens", listJson (fun (n : Nat) => (n : Json)) s.tokens),
     ("settled", optJson (fun (b : Bool) => Json.str (if b then "committed" else "aborted"))
       s.settled),
     ("backups", listJson (optJson rowJson) s.snapshots)]

/-- Replays steps, continuing past a refused one. -/
def replay (s : Hub.Upload.Restore.State) : List Input → List Json × Hub.Upload.Restore.State
  | [] => ([], s)
  | .event e :: rest =>
    match check s e with
    | .ok () =>
      let out := replay (apply s e) rest
      (outcomeJson (none : Option Hub.Upload.Restore.Refusal) :: out.1, out.2)
    | .error why =>
      let out := replay s rest
      (outcomeJson (some why) :: out.1, out.2)
  | .rowOnlyRelease :: rest =>
    match rowOnlyRelease s with
    | some released =>
      let out := replay released rest
      (outcomeJson (none : Option Hub.Upload.Restore.Refusal) :: out.1, out.2)
    | none =>
      let out := replay s rest
      (outcomeJson (some Hub.Upload.Restore.Refusal.notAborting) :: out.1, out.2)

/-- Takes the reconciler's steps until it has none, at most `fuel` of them. -/
def reconcile : Nat → Hub.Upload.Restore.State → List String × Hub.Upload.Restore.State
  | 0, s => ([], s)
  | fuel + 1, s =>
    match next s with
    | none => ([], s)
    | some e =>
      let out := reconcile fuel (apply s e)
      (eventName e :: out.1, out.2)

/-- Replays steps of the restore protocol. -/
def run (j : Json) : Except String Json := do
  let inputs ← (items j "steps").mapM parseStep
  let (verdicts, final) := replay .init inputs
  let base : List (String × Json) :=
    [("steps", Json.arr verdicts.toArray), ("state", stateJson final),
     ("next", optJson (fun (e : Hub.Upload.Restore.Event) => Json.str (eventName e)) (next final)),
     ("rank", rank final)]
  if flag j "reconcile" then
    let (taken, rest) := reconcile (rank final) final
    return Json.mkObj (base ++
      [("reconciled", Json.mkObj
        [("steps", listJson (fun (name : String) => Json.str name) taken),
         ("state", stateJson rest)])])
  else return Json.mkObj base

end Restore

/-! ## `upload-staging`

```text
input:  {"timing": {...}, "partTimeout": N, "expiresAt": N, "qualified": B, "waits": B,
         "steps": [STEP, ...]}
STEP:   {"op": "grant", "part": N, "checksum": N, "jnow": N}
      | {"op": "partLand", "content": BODY}
      | {"op": "report", "part": N}
      | {"op": "closeBegin" | "cleanBegin" | "sweepBegin", "jnow": N}
      | {"op": "recordLeak", "size": N}
      | {"op": "tick", "elapsed": N}
      | {"op": S}      S: createBegin createLand createDrop createFinish createGiveUp freeze
                          abort closeLand closeDrop closeFinish closeGiveUp verify promoted
                          cleanLand cleanDrop cleanFinish cleanGiveUp finish sweepLand
                          sweepDrop sweepFinish sweepGiveUp
output: {"steps": [{"accepted": true} | {"accepted": false, "reason": S}, ...],
         "session": S, "provider_now": N,
         "staging": {"state": "absent" | "open" | "closed" | "removed", "content": BODY | null},
         "composite_view": {"state": S, "content": BODY | null},
         "journal": {"abort/v1": B, "create-stage": S, "close-stage": S,
                     "verify-stage": BODY | null, "abort-stage": S,
                     "parts": [{"part": N, "checksum": N}, ...], "reported": [N, ...],
                     "last_capability_expiry": N, "leak": N | null, "sweep-stage": S},
         "in_flight": {"create": B, "close": B, "abort": B, "sweep": B},
         "stored_bytes": N, "next": S | null}
```

Replays `Hub.Upload.Lifecycle` for one session from admission. `qualified`
(default true) is the provider's class and `waits` (default false) whether
the journal applies the fail-closed rule; `partTimeout` defaults to 300 and
`expiresAt` to 1000. `jnow` is the journal's own clock reading and `tick`
advances the provider's clock. `composite_view` is the staging object as
`Hub.Upload.Complete` sees it, `stored_bytes` what the provider holds for the
session, and `next` the step the winding-down program would take. -/

namespace Staging

open Hub.Upload.Lifecycle

/-- One step of the lifecycle. -/
def parseStep (j : Json) : Except String Hub.Upload.Lifecycle.Event := do
  let op ← field String j "op"
  match op with
  | "createBegin" => return .createBegin
  | "createLand" => return .createLand
  | "createDrop" => return .createDrop
  | "createFinish" => return .createFinish
  | "createGiveUp" => return .createGiveUp
  | "grant" => return .grant (nat j "part") (nat j "checksum") (nat j "jnow")
  | "partLand" => return .partLand (parseBody (fieldOr Json j "content" Json.null))
  | "report" => return .report (nat j "part")
  | "freeze" => return .freeze
  | "abort" => return .abort
  | "closeBegin" => return .closeBegin (nat j "jnow")
  | "closeLand" => return .closeLand
  | "closeDrop" => return .closeDrop
  | "closeFinish" => return .closeFinish
  | "closeGiveUp" => return .closeGiveUp
  | "verify" => return .verify
  | "promoted" => return .promoted
  | "cleanBegin" => return .cleanBegin (nat j "jnow")
  | "cleanLand" => return .cleanLand
  | "cleanDrop" => return .cleanDrop
  | "cleanFinish" => return .cleanFinish
  | "cleanGiveUp" => return .cleanGiveUp
  | "recordLeak" => return .recordLeak (nat j "size")
  | "finish" => return .finish
  | "sweepBegin" => return .sweepBegin (nat j "jnow")
  | "sweepLand" => return .sweepLand
  | "sweepDrop" => return .sweepDrop
  | "sweepFinish" => return .sweepFinish
  | "sweepGiveUp" => return .sweepGiveUp
  | "tick" => return .tick (nat j "elapsed")
  | other => throw s!"unknown step: {other}"

/-- A step's name. -/
def eventName (e : Hub.Upload.Lifecycle.Event) : String :=
  headName e

/-- The staging upload as JSON. -/
def stagingJson : Option Stage → Json
  | none => Json.mkObj [("state", "absent"), ("content", Json.null)]
  | some stage => Complete.stageJson stage

/-- The state as JSON. -/
def stateJson (s : Hub.Upload.Lifecycle.State) : List (String × Json) :=
  [("session", Json.str (ctorName s.phase)),
   ("provider_now", s.now),
   ("staging", stagingJson s.stage),
   ("composite_view", Complete.stageJson (view s.stage)),
   ("journal", Json.mkObj
     [("abort/v1", Json.bool s.abortJ),
      ("create-stage", Complete.effName s.create),
      ("close-stage", Complete.effName s.close),
      ("verify-stage", optJson bodyJson s.verified),
      ("abort-stage", Complete.effName s.clean),
      ("parts", listJson (fun (p : Nat × Nat) =>
        Json.mkObj [("part", p.1), ("checksum", p.2)]) s.parts),
      ("reported", listJson (fun (n : Nat) => (n : Json)) s.reported),
      ("last_capability_expiry", s.lastExpiry),
      ("leak", optJson (fun (n : Nat) => (n : Json)) s.leak),
      ("sweep-stage", Complete.effName s.sweep)]),
   ("in_flight", Json.mkObj
     [("create", Json.bool s.createFlight), ("close", Json.bool s.closeFlight),
      ("abort", Json.bool s.cleanFlight), ("sweep", Json.bool s.sweepFlight)]),
   ("stored_bytes", stored s.stage),
   ("next", optJson (fun (e : Hub.Upload.Lifecycle.Event) => Json.str (eventName e)) (next s))]

/-- Replays steps of the lifecycle. -/
def run (j : Json) : Except String Json := do
  let su : Setup :=
    { tm := parseTiming j
      partTimeout := fieldOr Nat j "partTimeout" Setup.standard.partTimeout
      expiresAt := fieldOr Nat j "expiresAt" Setup.standard.expiresAt
      qualified := fieldOr Bool j "qualified" true
      waits := flag j "waits" }
  let events ← (items j "steps").mapM parseStep
  let (verdicts, final) := Hub.Upload.Lifecycle.run su .init events
  return Json.mkObj (("steps", listJson outcomeJson verdicts) :: stateJson final)

end Staging

/-! ## `upload-cursor`

```text
input:  {"budget": N, "pass": [N, ...], "due": [N, ...], "watch": N,
         "events": [{"op": "arrive" | "leave", "session": N} | {"op": "sweep"}, ...]}
      | {"rule": "roundRobin", "budget": N, "pass": [N, ...], "watch": N, "rounds": N}
output: {"bound": N | null, "sweeps": [[N, ...], ...], "inspected": B,
         "pass": [N, ...], "due": [N, ...]}
      | {"rule": "roundRobin", "inspected_sessions": [N, ...], "inspected": B}
```

The first form replays the pass cursor of `Hub.Upload.Fairness`: `pass` is
the rest of the current pass and `due` every due session, both in expiry
order. `bound` is the number of sweeps within which the model proves `watch`
is inspected, computed before any event; `sweeps` lists what each sweep
inspected; `inspected` says whether `watch` was among them. The second form
runs `rounds` rounds of the schedule that starves the round-robin rule:
before each sweep, `budget` sessions become due ahead of the cursor and join
the pass in progress. -/

namespace Cursor

open Hub.Upload.Fairness

/-- One event of a schedule. -/
def parseEvent (j : Json) : Except String Hub.Upload.Fairness.Event := do
  let op ← field String j "op"
  match op with
  | "arrive" => return .arrive (nat j "session")
  | "leave" => return .leave (nat j "session")
  | "sweep" => return .sweep
  | other => throw s!"unknown event: {other}"

/-- A list of sessions as JSON. -/
def idsJson (ids : List Nat) : Json :=
  listJson (fun (n : Nat) => (n : Json)) ids

/-- Replays a schedule of the cursor. -/
def run (j : Json) : Except String Json := do
  let budget := nat j "budget"
  let watch := nat j "watch"
  let pass := fieldOr (List Nat) j "pass" []
  if fieldOr String j "rule" "passes" == "roundRobin" then
    let inspected := roundRobinSeen budget watch (nat j "rounds") 0 pass
    return Json.mkObj
      [("rule", "roundRobin"), ("inspected_sessions", idsJson inspected),
       ("inspected", Json.bool (inspected.contains watch))]
  else
    let start : Hub.Upload.Fairness.Cursor := ⟨pass, fieldOr (List Nat) j "due" []⟩
    let events ← (items j "events").mapM parseEvent
    let (final, sweeps) := Hub.Upload.Fairness.run budget start events
    return Json.mkObj
      [("bound", optJson (fun (n : Nat) => (n : Json)) (bound budget start watch)),
       ("sweeps", listJson idsJson sweeps),
       ("inspected", Json.bool ((seen budget start events).contains watch)),
       ("pass", idsJson final.pass), ("due", idsJson final.due)]

end Cursor

end Reference.Upload
