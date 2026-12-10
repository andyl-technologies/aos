import Hub.Cache.MultipartAccounting
import Reference.Cache.Pipeline

/-!
# Reference adapter: multipart uploads

One command, `cache-multipart`, replays steps of `Hub.Cache.Multipart` from
an empty cache and prints, for each step, whether the model accepts it and
why not, and then the upload rows, the provider's sessions, the requests in
flight, the part-leak records, and the pipeline's tickets, quota, and store.

```text
input:  {"world": {"placements": [NAME, ...], "quota": N, "narOf": [[HASH, NAR], ...]},
         "hashes": [HASH, ...],
         "rules": {"holdUntilSettled": B, "bindDigest": B, "abortWaitsCreate": B,
                   "sessionRule": B},
         "multipart": {"uploadLifetime": N, "requestLifetime": N},
         "steps": [STEP, ...]}
STEP:   {"op": "begin", "id": N, "key": KEY, "placement": NAME, "size": N, "now": N}
      | {"op": "createLand" | "created" | "completed" | "abortSend" | "abortLand"
               | "abortConfirm" | "leakSettle" | "prune", "id": N}
      | {"op": "createClose" | "completeClose", "id": N, "now": N}
      | {"op": "partIssue", "id": N, "number": N, "digest": N, "size": N, "now": N}
      | {"op": "partLand", "id": N, "number": N, "digest": N, "size": N}
      | {"op": "completeSend" | "giveUp", "id": N, "now": N}
      | {"op": "completeLand", "id": N, "etag": N}
      | any step of `cache-tickets`
output: {"steps": [OUTCOME, ...],
         "cache_multipart_uploads": [UPLOAD, ...],
         "provider_sessions": [{"ticket": N, "parts": [PART, ...]}, ...],
         "creates_in_flight": [N, ...], "completes_in_flight": [N, ...],
         "part_leaks": [{"ticket": N, "placement": NAME, "key": KEY, "bytes": N}, ...],
         "part_leak_bytes": N, "stored_part_bytes": N,
         "cache_write_tickets": [TICKET, ...],
         "reserved": N, "used": N, "held": N, "quota_ledger": [...], "store": [...]}
UPLOAD: {"ticket": N, "placement": NAME, "key": KEY, "size": N, "expires": N,
         "create_until": N, "complete_until": N,
         "state": "creating" | "ready" | "completing" | "aborting" | "completed" | "aborted"
                | "leaked",
         "create_open": B, "complete_open": B, "parts": [PART, ...]}
PART:   {"number": N, "digest": N, "size": N}
```

Every rule defaults to on and every constant to its deployed value. A
refused step changes nothing and the replay continues. A step the pipeline
refuses is printed with the pipeline's reason, as in `cache-tickets`; the
reasons this layer adds are `rowExists`, `multipartTicket`,
`uploadUnsettled`, `noSuchUpload`, `wrongPhase`, `createNotFlying`,
`noSession`, `notOpen`, `requestLive`, `expired`, `partNumberTaken`, `partsExceedSize`,
`partUndeclared`, `noParts`, `completeNotFlying`, `partsIncomplete`,
`createOpen`, `completeOpen`, `sessionExists`, `ticketActive`, and
`holdDirect` (the pipeline's `hold` and `unhold` are not steps of their own
here), and it gives `notWritten` for its own check of the same fact. The
quota is the pipeline's: `held` in the output is the pipeline's counter of
held bytes, which `giveUp` raises and `leakSettle` lowers, and it equals
`part_leak_bytes`.
-/

open Lean

namespace Reference.Cache.Multipart

open Hub.Cache
open Reference.Coordination (outcomeJson)

/-- The name of a refusal. -/
def refusalName : Hub.Cache.Multipart.Refusal → String
  | .pipeline why => Reference.Cache.refusalName why
  | .rowExists => "rowExists"
  | .holdDirect => "holdDirect"
  | .multipartTicket => "multipartTicket"
  | .uploadUnsettled => "uploadUnsettled"
  | .noSuchUpload => "noSuchUpload"
  | .wrongPhase => "wrongPhase"
  | .createNotFlying => "createNotFlying"
  | .noSession => "noSession"
  | .notOpen => "notOpen"
  | .requestLive => "requestLive"
  | .expired => "expired"
  | .partNumberTaken => "partNumberTaken"
  | .partsExceedSize => "partsExceedSize"
  | .partUndeclared => "partUndeclared"
  | .noParts => "noParts"
  | .completeNotFlying => "completeNotFlying"
  | .partsIncomplete => "partsIncomplete"
  | .notWritten => "notWritten"
  | .createOpen => "createOpen"
  | .completeOpen => "completeOpen"
  | .sessionExists => "sessionExists"
  | .ticketActive => "ticketActive"

/-- The name of a row's phase. -/
def phaseName : Hub.Cache.Multipart.Phase → String
  | .creating => "creating"
  | .ready => "ready"
  | .completing => "completing"
  | .aborting => "aborting"
  | .completed => "completed"
  | .aborted => "aborted"
  | .leaked => "leaked"

/-- The rules an input leaves in force; each defaults to on. -/
def parseRules (j : Json) : Hub.Cache.Multipart.Rules :=
  let given := fieldOr Json j "rules" Json.null
  { holdUntilSettled := fieldOr Bool given "holdUntilSettled" true
    bindDigest := fieldOr Bool given "bindDigest" true
    abortWaitsCreate := fieldOr Bool given "abortWaitsCreate" true
    sessionRule := fieldOr Bool given "sessionRule" true }

/-- The lifetimes an input names; each defaults to its deployed value. -/
def parseLifetimes (j : Json) : Hub.Cache.Multipart.Timing :=
  let given := fieldOr Json j "multipart" Json.null
  let standard := Hub.Cache.Multipart.Timing.standard
  { uploadLifetime := fieldOr Nat given "uploadLifetime" standard.uploadLifetime
    requestLifetime := fieldOr Nat given "requestLifetime" standard.requestLifetime }

/-- A part named by a step. -/
def parsePart (j : Json) : Hub.Cache.Multipart.Part :=
  { number := nat j "number", digest := nat j "digest", size := nat j "size" }

/-- A part as JSON. -/
def partJson (p : Hub.Cache.Multipart.Part) : Json :=
  Json.mkObj [("number", p.number), ("digest", p.digest), ("size", p.size)]

/-- A provider session as JSON. -/
def sessionJson (x : Hub.Cache.Multipart.Session) : Json :=
  Json.mkObj [("ticket", x.ticket), ("parts", listJson partJson x.parts)]

section

variable [Names]

/-- One step of the input: a step of this layer, or else a pipeline step. -/
def parseStep (j : Json) : Except String Hub.Cache.Multipart.Event := do
  let id := nat j "id"
  match (← field String j "op") with
  | "begin" =>
    return .begin id (← parseKey (← field Json j "key")) (← parsePlacement j) (nat j "size")
      (nat j "now")
  | "createLand" => return .createLand id
  | "created" => return .created id
  | "createClose" => return .createClose id (nat j "now")
  | "partIssue" => return .partIssue id (parsePart j) (nat j "now")
  | "partLand" => return .partLand id (parsePart j)
  | "completeSend" => return .completeSend id (nat j "now")
  | "completeLand" => return .completeLand id (nat j "etag")
  | "completeClose" => return .completeClose id (nat j "now")
  | "completed" => return .completed id
  | "abortSend" => return .abortSend id
  | "abortLand" => return .abortLand id
  | "abortConfirm" => return .abortConfirm id
  | "giveUp" => return .giveUp id (nat j "now")
  | "leakSettle" => return .leakSettle id
  | "prune" => return .prune id
  | _ => return .cache (← Reference.Cache.parseStep j)

/-- An upload row as JSON. -/
def uploadJson (u : Hub.Cache.Multipart.Upload) : Json :=
  Json.mkObj [("ticket", u.ticket), ("placement", placementName u.loc.placement),
    ("key", keyJson u.loc.key), ("size", u.size), ("expires", u.expires),
    ("create_until", u.createUntil), ("complete_until", u.completeUntil),
    ("state", phaseName u.phase), ("create_open", Json.bool u.createOpen),
    ("complete_open", Json.bool u.completeOpen), ("parts", listJson partJson u.parts)]

/-- A part-leak record as JSON. -/
def leakJson (x : Hub.Cache.Multipart.PartLeak) : Json :=
  Json.mkObj [("ticket", x.ticket), ("placement", placementName x.loc.placement),
    ("key", keyJson x.loc.key), ("bytes", x.bytes)]

/-- Replays the input's steps from an empty cache and prints the per-step
outcomes and the final state. -/
def replay (j : Json) : Except String Json := do
  let world := parseWorld j
  let events ← (items j "steps").mapM parseStep
  let (outcomes, final) :=
    Hub.Cache.Multipart.trace (parseRules j) world (parseTiming j) (parseLifetimes j)
      Hub.Cache.Multipart.State.initial events
  let view : View := { world := world, hashes := nats j "hashes", state := final.cache }
  return Json.mkObj
    ([("steps", listJson (outcomeJson refusalName) outcomes),
      ("cache_multipart_uploads", listJson uploadJson final.uploads),
      ("provider_sessions", listJson sessionJson final.sessions),
      ("creates_in_flight", natsJson final.creates),
      ("completes_in_flight", natsJson final.completes),
      ("part_leaks", listJson leakJson final.leaks),
      ("part_leak_bytes", Hub.Cache.Multipart.leakBytes final.leaks),
      ("stored_part_bytes", Hub.Cache.Multipart.storedBytes final.sessions)] ++
      ticketsSection view ++ quotaSection view ++ storeSection view)

end

/-- Reads the deployment's placement names from the input, then replays the
input in that deployment. -/
def run (j : Json) : Except String Json :=
  let names : Names := ⟨parseNames j⟩
  @replay names j

end Reference.Cache.Multipart

namespace Reference.Cache

/-- The command of the multipart layer. -/
def multipartCommands : List Reference.Command :=
  [("cache-multipart", Multipart.run)]

/-- The command table of this module on its own. -/
def Multipart.commands : List Reference.Command := multipartCommands

end Reference.Cache
