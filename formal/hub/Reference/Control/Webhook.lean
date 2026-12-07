import Hub.Control.Webhook
import Hub.Control.Canonical
import Reference.Control.Common

/-!
# Reference command `webhook`: webhook deliveries

```text
input:  {"backoff": [N, ...],
         "posting": {"lease": N, "postTimeout": N, "batch": N, "margin": N, "skew": N,
                     "ask": [{"claimed": N, "now": N}, ...]},
         "verify": [{"secret": S, "tolerance": N, "now": N,
                     "captured":  {"deliveryId": N, "timestamp": N, "body": S},
                     "presented": {"deliveryId": N, "timestamp": N, "body": S}}, ...],
         "timing": {"lease": N, "backoffBase": N, "backoffCap": N, "maxAttempts": N,
                    "maxClaims": N, "retention": N},
         "steps": [STEP, ...]}
STEP:   {"op": "enqueue",   "webhook": S, "event": N}
      | {"op": "claim",     "webhook": S, "event": N, "worker": S, "now": N}
      | {"op": "heartbeat", "webhook": S, "event": N, "claim": N, "now": N}
      | {"op": "fail",      "webhook": S, "event": N, "claim": N, "now": N}
      | {"op": "lapse",     "webhook": S, "event": N, "now": N}
      | {"op": "prune",     "webhook": S, "event": N, "now": N}
      | {"op": "crash",     "worker": S}
      | {"op": "post",      "webhook": S, "event": N, "claim": N}
      | {"op": "ack",       "webhook": S, "event": N, "claim": N, "now": N}
      | {"op": "delete",    "webhook": S}
      | {"op": "terminate", "webhook": S, "event": N, "now": N}
      | {"op": "work-complete", "webhook": S, "event": N, "claim": N, "now": N}
      | {"op": "work-abandon",  "webhook": S, "event": N, "now": N}
      | {"op": "work-submit",   "webhook": S, "event": N}
output: {"backoff_secs": [N, ...],
         "posting": {"valid": B, "may_post": [B, ...]},
         "verify": [{"timestamped": B, "body_only": B, "signed_bytes": HEX,
                     "captured_signed_bytes": HEX, "body_only_signed_bytes": HEX}, ...],
         "steps": [{"accepted": true} | {"accepted": false, "reason": S}, ...],
         "webhook_deliveries": [{"webhook_id": S, "outbox_event_id": N,
                                 "state": "pending" | "delivered" | "failed",
                                 "claim_owner": S | null, "claim_expires_at": N | null,
                                 "next_attempt_at": N | null, "failure": S | null,
                                 "attempts": N, "claims": N, "finished_at": N | null}, ...],
         "posts": [{"delivery_id": {"webhook": S, "event": N}, "claim": N}, ...],
         "deleted_webhooks": [S, ...]}
```

Every part of the input is optional. `backoff_secs` is the retry delay after
each given number of failed attempts. `posting` defaults field by field to
the deployed constants; `valid` says whether they satisfy the inequalities
and each `ask` whether a worker that claimed at `claimed` may start a POST at
its reading `now`. Each `verify` entry presents the tag of the `captured`
message with the `presented` message at the subscriber's reading `now`:
`timestamped` is the specification's check, `body_only` the check of a
signature over the body alone. The command computes no MAC. `signed_bytes`
is the canonical encoding of the presented delivery
(`Hub.Control.Canonical.encodeDelivery`, the body as UTF-8) in hexadecimal:
the exact bytes an implementation computes `HMAC-SHA-256(secret, bytes)`
over, and `captured_signed_bytes` the same for the captured delivery. The
model's tag is the pair of secret and signed bytes, so its tag comparison is
a comparison of the bytes under the same secret. `body_only_signed_bytes` is
what a body-only signature covers: the body alone. `timing` defaults
to the webhook delivery constants. `posts` is oldest first. Reasons are the
job protocol's (see the `job` command) and `notWorkerStep` (the three
`work-` steps: a worker presenting a raw job completion, abandon, or submit
as its own work, bypassing `ack`, `terminate`, and `enqueue`), `webhookDeleted`,
`notGranted`, `notPosted`, `alreadyDeleted`, `webhookActive`. -/

open Lean

namespace Reference.Control

open Reference.Coordination (outcomeJson stringsJson strings)

namespace Webhook

open Hub.Control.Webhook

/-- The name of a refusal. -/
def refusalName : Refusal → String
  | .job why => Reference.Coordination.Job.refusalName why
  | .notWorkerStep => "notWorkerStep"
  | .webhookDeleted => "webhookDeleted"
  | .notGranted => "notGranted"
  | .notPosted => "notPosted"
  | .alreadyDeleted => "alreadyDeleted"
  | .webhookActive => "webhookActive"

/-- One step of the input. -/
def parseStep (j : Json) : Except String (Event String String) := do
  let op ← field String j "op"
  let delivery : Except String (String × Nat) := do
    return (← field String j "webhook", nat j "event")
  match op with
  | "enqueue" => return .enqueue (← field String j "webhook") (nat j "event")
  | "claim" => return .work (.claim (← delivery) (← field String j "worker") (nat j "now"))
  | "heartbeat" => return .work (.heartbeat (← delivery) (nat j "claim") (nat j "now"))
  | "fail" => return .work (.fail (← delivery) (nat j "claim") (nat j "now"))
  | "lapse" => return .work (.lapse (← delivery) (nat j "now"))
  | "prune" => return .work (.prune (← delivery) (nat j "now"))
  | "crash" => return .work (.crash (← field String j "worker"))
  | "post" => return .post (← delivery) (nat j "claim")
  | "ack" => return .ack (← delivery) (nat j "claim") (nat j "now")
  | "delete" => return .delete (← field String j "webhook")
  | "terminate" => return .terminate (← delivery) (nat j "now")
  | "work-complete" => return .work (.complete (← delivery) (nat j "claim") () (nat j "now"))
  | "work-abandon" => return .work (.abandon (← delivery) (nat j "now"))
  | "work-submit" => return .work (.submit (← delivery) () [])
  | other => throw s!"unknown webhook step: {other}"

/-- The delivery state a job phase is stored as, with the phase's own
fields. -/
def phaseFields : Hub.Job.Phase String Unit → List (String × Json)
  | .blocked => [("state", "pending")]
  | .pending => [("state", "pending")]
  | .claimed owner expires =>
    [("state", "pending"), ("claim_owner", owner), ("claim_expires_at", expires)]
  | .retry after => [("state", "pending"), ("next_attempt_at", after)]
  | .succeeded _ => [("state", "delivered")]
  | .dead reason =>
    [("state", "failed"), ("failure", Reference.Coordination.Job.deathName reason)]

/-- A delivery row as JSON. -/
def rowJson (j : Row String String) : Json :=
  let described := phaseFields j.phase
  let slot (key : String) : String × Json := (key, (described.lookup key).getD Json.null)
  Json.mkObj
    [("webhook_id", j.id.1), ("outbox_event_id", j.id.2), slot "state", slot "claim_owner",
     slot "claim_expires_at", slot "next_attempt_at", slot "failure", ("attempts", j.attempt),
     ("claims", j.claims), ("finished_at", optJson (fun (n : Nat) => n) j.finished)]

/-- The posting constants an input names, defaulting to the deployed ones. -/
def parsePosting (t : Json) : Posting :=
  { lease := fieldOr Nat t "lease" Posting.standard.lease
    postTimeout := fieldOr Nat t "postTimeout" Posting.standard.postTimeout
    batch := fieldOr Nat t "batch" Posting.standard.batch
    margin := fieldOr Nat t "margin" Posting.standard.margin
    skew := fieldOr Nat t "skew" Posting.standard.skew }

/-- Whether posting constants satisfy the inequalities, by evaluating
them. -/
def postingValid (tm : Posting) : Bool :=
  decide (0 < tm.batch) && decide (tm.batch * tm.postTimeout + tm.margin ≤ tm.lease) &&
    decide (tm.skew ≤ tm.margin)

/-- A message from JSON. -/
def parseMessage (j : Json) : Message String :=
  ⟨nat j "deliveryId", nat j "timestamp", fieldOr String j "body" ""⟩

/-- The canonical bytes of a delivery: what the signature covers. -/
def signedBytes (m : Message String) : List Nat :=
  Hub.Control.Canonical.encodeDelivery bytesOf m

/-- The tag the commands give the model: the secret and the signed bytes
themselves. An implementation uses HMAC-SHA-256 of the same bytes. -/
def bytesMac (secret : String) (m : Message String) : List Nat × List Nat :=
  (bytesOf secret, signedBytes m)

/-- The tag of a signature over the body alone. -/
def bodyMac (secret body : String) : List Nat × List Nat :=
  (bytesOf secret, bytesOf body)

/-- One signature question answered by the model's two checks, with the
bytes each signature covers. -/
def verifyJson (j : Json) : Json :=
  let secret := fieldOr String j "secret" ""
  let captured := parseMessage (fieldOr Json j "captured" Json.null)
  let presented := parseMessage (fieldOr Json j "presented" Json.null)
  Json.mkObj
    [("timestamped",
      Json.bool (verify (bytesMac secret) (nat j "tolerance") (nat j "now")
        ⟨presented, bytesMac secret captured⟩)),
     ("body_only",
      Json.bool (verifyBodyOnly (bodyMac secret) ⟨presented, bodyMac secret captured.body⟩)),
     ("signed_bytes", hex (signedBytes presented)),
     ("captured_signed_bytes", hex (signedBytes captured)),
     ("body_only_signed_bytes", hex (bytesOf presented.body))]

/-- Answers the pure questions and replays delivery steps. -/
def run (j : Json) : Except String Json := do
  let posting := fieldOr Json j "posting" Json.null
  let tmPost := parsePosting posting
  let mayPosts := (items posting "ask").map fun ask =>
    Json.bool (mayPost tmPost (nat ask "now") (nat ask "claimed" + tmPost.lease))
  let tm := Reference.Coordination.Job.parseTiming j
  let events ← (items j "steps").mapM parseStep
  let (outcomes, final) := trace tm State.initial events
  let posts := final.posts.reverse.map fun p =>
    Json.mkObj
      [("delivery_id", Json.mkObj [("webhook", p.delivery.1), ("event", p.delivery.2)]),
       ("claim", p.claim)]
  return Json.mkObj
    [("backoff_secs", natsJson ((nats j "backoff").map backoffSecs)),
     ("posting",
      Json.mkObj
        [("valid", Json.bool (postingValid tmPost)), ("may_post", Json.arr mayPosts.toArray)]),
     ("verify", listJson verifyJson (items j "verify")),
     ("steps", listJson (outcomeJson refusalName) outcomes),
     ("webhook_deliveries", listJson rowJson final.jobs.jobs),
     ("posts", Json.arr posts.toArray),
     ("deleted_webhooks", stringsJson final.deleted.reverse)]

/-- The command this module adds to `hub-model`. -/
def commands : List Reference.Command := [("webhook", run)]

end Webhook

end Reference.Control
