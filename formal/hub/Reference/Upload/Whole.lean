import Hub.Upload.WholeNative
import Reference.Upload.Completion

/-!
# Reference command: the whole direct-upload protocol

`upload-whole` replays steps of `Hub.Upload.Whole`: any number of sessions on
any final keys, each key's guard, each session's staging upload and journal,
tokens, backups, and database restores.

```text
input:  {"timing": {...}, "slots": N, "expiresAt": N, "partTimeout": N,
         "qualified": B, "waits": B, "unforgeable": B,
         "rules": {"finishOnRow": B, "releaseOnRow": B},
         "watch": [{"key": N, "session": N}, ...],
         "steps": [STEP, ...]}
STEP:   {"op": "admit", "key": N, "session": N, "declared": BODY, "pins": N, "now": N}
      | {"op": "sql", "key": N, "session": N, "row": ROW_TRANSITION}
      | {"op": "adopt", "key": N, "session": N, "incarnation": N, "upload": N}
      | {"op": "stage", "key": N, "session": N, "step": STAGING_STEP}
      | {"op": "freezeJ" | "promotedJ" | "wind" | "markSettled" | "deleteJournal"
               | "reserve" | "ack" | "release" | "orphan", "key": N, "session": N}
      | {"op": "promote", "key": N, "token": TOKEN}
      | {"op": "reissue", "key": N, "session": N, "now": N}
      | {"op": "guard", "key": N, "step": GUARD_STEP}
      | {"op": "tick", "elapsed": N} | {"op": "snapshot"} | {"op": "restore", "index": N}
TOKEN:  {"session": N, "version": N, "key": N, "body": BODY, "expires": N}
output: {"steps": [{"accepted": B, "reason": S}, ...], "free_slots": N,
         "tokens_signed": N, "backups": N, "sessions": [SESSION, ...], "keys": [KEY, ...]}
```

`ROW_TRANSITION` is the row transition of `upload-session`, `STAGING_STEP` the
step of `upload-staging`, and `GUARD_STEP` the guard step of
`upload-complete`. Every setup field is optional and defaults to the deployed
setup. `rules` weakens one of the protocol's own rules; it exists so that a
counterexample can be replayed next to the strict refusal of the same steps.
A refusal by the row, the guard, or the staging lifecycle is reported as
`row:`, `guard:`, or `stage:` followed by that model's reason.

`watch` lists the sessions to print; without it, the sessions that have a
row at the end are printed. `keys` are the final keys of the printed
sessions.
-/

open Lean

namespace Reference.Upload.Whole

open Hub.Upload
open Hub.Store (Body)

/-- The reason for a refusal, with the model that gave it. -/
def refusalName : Hub.Upload.Whole.Refusal → String
  | .row why => "row:" ++ ctorName why
  | .guard why => "guard:" ++ ctorName why
  | .stage why => "stage:" ++ ctorName why
  | other => ctorName other

/-- A step's verdict. -/
def verdictJson : Option Hub.Upload.Whole.Refusal → Json
  | none => Json.mkObj [("accepted", Json.bool true)]
  | some why => Json.mkObj [("accepted", Json.bool false), ("reason", Json.str (refusalName why))]

/-- A promotion token. -/
def parseToken (j : Json) : Hub.Upload.Token.Token :=
  ⟨nat j "session", nat j "version", nat j "key", parseBody (fieldOr Json j "body" Json.null),
    nat j "expires"⟩

/-- One step of the protocol. -/
def parseStep (j : Json) : Except String Hub.Upload.Whole.Event := do
  let op ← field String j "op"
  let k := nat j "key"
  let i := nat j "session"
  match op with
  | "admit" =>
    return .admit k i (parseBody (fieldOr Json j "declared" Json.null)) (nat j "pins") (nat j "now")
  | "sql" => return .sql k i (← parseOp (fieldOr Json j "row" Json.null))
  | "adopt" => return .adopt k i (nat j "incarnation") (nat j "upload")
  | "stage" => return .stage k i (← Staging.parseStep (fieldOr Json j "step" Json.null))
  | "freezeJ" => return .freezeJ k i
  | "promotedJ" => return .promotedJ k i
  | "wind" => return .wind k i
  | "markSettled" => return .markSettled k i
  | "deleteJournal" => return .deleteJournal k i
  | "tick" => return .tick (nat j "elapsed")
  | "reserve" => return .reserve k i
  | "promote" => return .promote k (parseToken (fieldOr Json j "token" Json.null))
  | "reissue" => return .reissue k i (nat j "now")
  | "guard" => return .guard k (← Complete.parseGuard (fieldOr Json j "step" Json.null))
  | "ack" => return .ack k i
  | "release" => return .release k i
  | "orphan" => return .orphan k i
  | "snapshot" => return .snapshot
  | "restore" => return .restore (nat j "index")
  | other => throw s!"unknown step: {other}"

/-- The setup an input names, defaulting to the deployed one. -/
def parseSetup (j : Json) : Hub.Upload.Whole.Setup :=
  let d := Hub.Upload.Whole.Setup.standard
  let rules := fieldOr Json j "rules" Json.null
  let expiresAt := fieldOr Nat j "expiresAt" 1000
  { d with
    cfg := { d.cfg with tm := parseTiming j }
    partTimeout := fieldOr Nat j "partTimeout" d.partTimeout
    qualified := fieldOr Bool j "qualified" d.qualified
    waits := flag j "waits"
    expiry := fun _ _ => expiresAt
    unforgeable := fieldOr Bool j "unforgeable" d.unforgeable
    slots := fieldOr Nat j "slots" d.slots
    rules := ⟨flag rules "finishOnRow", flag rules "releaseOnRow"⟩ }

/-- The guard's book for one session. -/
def bookName : Hub.Upload.Whole.Book → String
  | .unopened => "unopened"
  | .reserved => "reserved"
  | .pending _ => "pending"
  | .stored .. => "stored"
  | .refused => "refused"
  | .closedCommitted .. => "closed_committed"
  | .closedAborted => "closed_aborted"

/-- One session: its row, its book at the guard, and its journal. -/
def sessionJson (s : Hub.Upload.Whole.State) (k : Hub.Upload.Whole.Key) (i : SessId) : Json :=
  let b := Hub.Upload.Whole.book s k i
  let life := s.life k i
  Json.mkObj
    [("key", k), ("session", i),
     ("direct_upload_sessions", optJson rowJson (s.sql.rows k i)),
     ("guard", Json.mkObj
       [("book", Json.str (bookName b)), ("body", optJson bodyJson b.named),
        ("holds_reservation", Json.bool b.holds),
        ("token_recorded", Json.bool (s.recorded k i).isSome)]),
     ("journal", Json.mkObj
       [("phase", Json.str (ctorName life.phase)),
        ("settled", optJson Json.bool (s.settled k i)),
        ("deleted", Json.bool (s.deleted k i)),
        ("create-stage", Complete.effName life.create),
        ("abort-stage", Complete.effName life.clean),
        ("leak", Complete.natOpt life.leak)]),
     ("staging", Staging.stagingJson life.stage)]

/-- One final key: what it holds and what the guard has pending. -/
def keyJson (s : Hub.Upload.Whole.State) (k : Hub.Upload.Whole.Key) : Json :=
  let g := s.guard k
  Json.mkObj
    [("key", k),
     ("object", optJson (fun o => Json.mkObj [("digest", o.digest), ("size", o.size)]) g.object),
     ("reserved_by", Complete.natOpt (s.owner k)),
     ("pending", Complete.natOpt (g.pending.map (·.id))),
     ("guard_now", g.now)]

/-- The sessions to print: those named by `watch`, or those with a row. -/
def watched (j : Json) (s : Hub.Upload.Whole.State) : List (Hub.Upload.Whole.Key × SessId) :=
  match items j "watch" with
  | [] => s.sql.ids.reverse.eraseDups
  | named => named.map fun w => (nat w "key", nat w "session")

/-- Replays steps of the whole protocol. -/
def run (j : Json) : Except String Json := do
  let su := parseSetup j
  let events ← (items j "steps").mapM parseStep
  let (verdicts, final) := Hub.Upload.Whole.run su (.init su) events
  let sessions := watched j final
  let keys := (sessions.map (·.1)).eraseDups
  return Json.mkObj
    [("steps", listJson verdictJson verdicts),
     ("free_slots", final.sql.free),
     ("tokens_signed", final.issued.length),
     ("backups", final.snaps.length),
     ("sessions", listJson (fun (p : Hub.Upload.Whole.Key × SessId) => sessionJson final p.1 p.2) sessions),
     ("keys", listJson (keyJson final) keys)]

end Reference.Upload.Whole
