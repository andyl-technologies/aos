import Hub.Control.OutboxInvariant
import Hub.Control.OutboxRetentionInvariant
import Hub.Control.Subscription
import Reference.Control.Common

/-!
# Reference command `outbox`: the event outbox

```text
input:  {"timing": {"maxAttempts": N}, "steps": [STEP, ...]}
STEP:   {"op": "commit", "discipline": "inline" | "derived", "wellFormed": B}
      | {"op": "drain",   "id": N}
      | {"op": "stumble", "id": N}
      | {"op": "poison",  "id": N}
      | {"op": "subscribe",   "webhook": S}
      | {"op": "unsubscribe", "webhook": S}
      | {"op": "read"}
      | {"op": "crash"}
output: {"steps": [{"accepted": true} | {"accepted": false, "reason": S}, ...],
         "topology_event_outbox": [{"event_id": N, "audit_discipline": S, "well_formed": B,
                                    "state": "pending" | "materialized" | "dead",
                                    "dead_reason": "malformed" | "exhausted" | null,
                                    "attempts": N}, ...],
         "audit_log": [{"mutation": N, "source": "inline" | "derived" | "deadLetter"}, ...],
         "webhook_deliveries": [{"webhook": S, "outbox_event_id": N}, ...],
         "webhooks": [S, ...]}
```

`wellFormed` defaults to true. Mutations, and so events, are numbered from
zero in commit order. `audit_log` and `webhook_deliveries` are oldest first.
Reasons are `noSuchEvent`, `alreadySettled`, `malformed`,
`attemptsExhausted`, `stillDeliverable`, `alreadySubscribed`,
`notSubscribed`.

Two optional sections of the input replay the retention protocol
(`Hub.Control.OutboxRetention`) and the subscription protocol
(`Hub.Control.Subscription`), each from its own initial state and through its
own `trace`. Each adds one key of the same name to the output; an input
without the section gets no such key.

```text
input:  {..., "retention": {"timing": {"retention": N, "resolvedRetention": N},
                            "steps": [RSTEP, ...]}}
RSTEP:  {"op": "commit", "discipline": "inline" | "derived", "now": N}
      | {"op": "materialize", "id": N, "now": N, "webhooks": [S, ...]}
      | {"op": "poison", "id": N, "reason": "malformed" | "exhausted", "now": N}
      | {"op": "finish", "webhook": S, "id": N, "outcome": "delivered" | "failed"}
      | {"op": "resolve", "id": N, "now": N}
      | {"op": "prune", "id": N, "now": N}
      | {"op": "crash"}
output: {..., "retention":
         {"steps": [{"accepted": true} | {"accepted": false, "reason": S}, ...],
          "topology_event_outbox": [{"event_id": N, "audit_discipline": S, "created_at": N,
                                     "state": "pending" | "materialized" | "dead" | "resolved",
                                     "at": N | null, "dead_reason": S | null,
                                     "open_deliveries": N}, ...],
          "audit_log": [{"mutation": N, "source": S}, ...],
          "webhook_deliveries": [{"webhook": S, "outbox_event_id": N,
                                  "status": "pending" | "delivered" | "failed"}, ...]}}
```

`timing` defaults to the standard retentions, in seconds. Every `now` is the
clock of the actor taking the step. The rows printed are the rows remaining
after the replay. Reasons are `noSuchEvent`, `alreadySettled`,
`duplicateReceiver`, `noOpenDelivery`, `notDeadLetter`, `stillPending`,
`deadLetterUnresolved`, `deliveriesOpen`, `retentionNotPassed`.

```text
input:  {..., "matching": {"steps": [MSTEP, ...], "ask": [EVENT, ...]}}
MSTEP:  {"op": "commit", "scope": [S, ...], "kind": S}
      | {"op": "subscribe", "id": N, "webhook": S, "scope": [S, ...], "kinds": [S, ...]}
      | {"op": "unsubscribe", "id": N}
      | {"op": "change", "id": N, "newId": N, "scope": [S, ...], "kinds": [S, ...]}
      | {"op": "delete", "webhook": S}
      | {"op": "materialize", "seq": N}
      | {"op": "compact", "id": N}
      | {"op": "crash"}
EVENT:  {"scope": [S, ...], "kind": S, "seq": N}
output: {..., "matching":
         {"steps": [{"accepted": true} | {"accepted": false, "reason": S}, ...],
          "next_seq": N,
          "webhook_subscriptions": [{"id": N, "webhook": S, "scope": [S, ...], "events": [S, ...],
                                     "since_seq": N, "closed_seq": N | null}, ...],
          "unsettled": [EVENT, ...],
          "deleted_webhooks": [S, ...],
          "fanout": [{"outbox_event_id": N, "webhooks": [S, ...]}, ...],
          "answers": [{"receivers": [S, ...], "live_receivers": [S, ...]}, ...]}}
```

A scope is the path from the root; `[]` is the root. An empty `kinds` or
`events` list means every kind. Events are numbered from zero in commit
order. `fanout` lists, oldest first, what each materialization inserted
delivery rows for. Each answer is `receivers` and `liveReceivers` of the
asked event against the final subscription log and deleted webhooks; the
event need not have been committed. Reasons are `idTaken`, `webhookDeleted`,
`notSubscribed`, `noSuchEvent`, `stillNeeded`. -/

open Lean

namespace Reference.Control

open Reference.Coordination (outcomeJson stringsJson strings)

/-! ## The `retention` section -/

namespace OutboxRetention

open Hub.Control.OutboxRetention

/-- The name of a retention refusal. -/
def refusalName : Refusal → String
  | .noSuchEvent => "noSuchEvent"
  | .alreadySettled => "alreadySettled"
  | .duplicateReceiver => "duplicateReceiver"
  | .noOpenDelivery => "noOpenDelivery"
  | .notDeadLetter => "notDeadLetter"
  | .stillPending => "stillPending"
  | .deadLetterUnresolved => "deadLetterUnresolved"
  | .deliveriesOpen => "deliveriesOpen"
  | .retentionNotPassed => "retentionNotPassed"

/-- One step of the section. -/
def parseStep (j : Json) : Except String (Event String) := do
  let op ← field String j "op"
  match op with
  | "commit" =>
    let discipline ←
      match fieldOr String j "discipline" "derived" with
      | "inline" => pure Hub.Control.Outbox.Discipline.inline
      | "derived" => pure Hub.Control.Outbox.Discipline.derived
      | other => throw s!"unknown audit discipline: {other}"
    return .commit discipline (nat j "now")
  | "materialize" => return .materialize (nat j "id") (nat j "now") (strings j "webhooks")
  | "poison" =>
    let reason ←
      match fieldOr String j "reason" "malformed" with
      | "malformed" => pure Hub.Control.Outbox.Reason.malformed
      | "exhausted" => pure Hub.Control.Outbox.Reason.exhausted
      | other => throw s!"unknown dead-letter reason: {other}"
    return .poison (nat j "id") reason (nat j "now")
  | "finish" =>
    let outcome ←
      match fieldOr String j "outcome" "delivered" with
      | "delivered" => pure Outcome.delivered
      | "failed" => pure Outcome.failed
      | other => throw s!"unknown delivery outcome: {other}"
    return .finish (← field String j "webhook") (nat j "id") outcome
  | "resolve" => return .resolve (nat j "id") (nat j "now")
  | "prune" => return .prune (nat j "id") (nat j "now")
  | "crash" => return .crash
  | other => throw s!"unknown retention step: {other}"

/-- The name of a dead-letter reason. -/
def reasonName : Hub.Control.Outbox.Reason → String
  | .malformed => "malformed"
  | .exhausted => "exhausted"

/-- An outbox row as JSON. -/
def entryJson (e : Entry) : Json :=
  let (state, at_, reason) : String × Json × Json :=
    match e.status with
    | .pending => ("pending", Json.null, Json.null)
    | .materialized at_ => ("materialized", at_, Json.null)
    | .dead why at_ => ("dead", at_, reasonName why)
    | .resolved at_ => ("resolved", at_, Json.null)
  let discipline : String :=
    match e.discipline with
    | .inline => "inline"
    | .derived => "derived"
  Json.mkObj
    [("event_id", e.id), ("audit_discipline", discipline), ("created_at", e.created),
     ("state", state), ("at", at_), ("dead_reason", reason),
     ("open_deliveries", e.openDeliveries)]

/-- A delivery row as JSON. -/
def deliveryJson (d : Delivery String) : Json :=
  let status : String :=
    match d.outcome with
    | none => "pending"
    | some .delivered => "delivered"
    | some .failed => "failed"
  Json.mkObj [("webhook", d.webhook), ("outbox_event_id", d.event), ("status", status)]

/-- Replays the retention steps from nothing. -/
def run (auditJson : Hub.Control.Outbox.AuditRow → Json) (j : Json) : Except String Json := do
  let timing := fieldOr Json j "timing" Json.null
  let tm : Timing :=
    ⟨fieldOr Nat timing "retention" Timing.standard.retention,
     fieldOr Nat timing "resolvedRetention" Timing.standard.resolvedRetention⟩
  let events ← (items j "steps").mapM parseStep
  let (outcomes, final) := trace tm State.initial events
  return Json.mkObj
    [("steps", listJson (outcomeJson refusalName) outcomes),
     ("topology_event_outbox", listJson entryJson final.outbox),
     ("audit_log", listJson auditJson final.audit.reverse),
     ("webhook_deliveries", listJson deliveryJson final.deliveries)]

end OutboxRetention

/-! ## The `matching` section -/

namespace OutboxMatching

open Hub.Control.Subscription

/-- The name of a subscription refusal. -/
def refusalName : Refusal → String
  | .idTaken => "idTaken"
  | .webhookDeleted => "webhookDeleted"
  | .notSubscribed => "notSubscribed"
  | .noSuchEvent => "noSuchEvent"
  | .stillNeeded => "stillNeeded"

/-- One step of the section. -/
def parseStep (j : Json) : Except String (Event String String String) := do
  let op ← field String j "op"
  match op with
  | "commit" => return .commit (strings j "scope") (← field String j "kind")
  | "subscribe" =>
    return .subscribe (nat j "id") (← field String j "webhook") (strings j "scope")
      (strings j "kinds")
  | "unsubscribe" => return .unsubscribe (nat j "id")
  | "change" =>
    return .change (nat j "id") (nat j "newId") (strings j "scope") (strings j "kinds")
  | "delete" => return .delete (← field String j "webhook")
  | "materialize" => return .materialize (nat j "seq")
  | "compact" => return .compact (nat j "id")
  | "crash" => return .crash
  | other => throw s!"unknown matching step: {other}"

/-- An event from JSON. -/
def parseEvent (j : Json) : Except String (Emitted String String) := do
  return ⟨strings j "scope", ← field String j "kind", nat j "seq"⟩

/-- An event as JSON. -/
def eventJson (e : Emitted String String) : Json :=
  Json.mkObj [("scope", stringsJson e.scope), ("kind", e.kind), ("seq", e.seq)]

/-- A subscription row as JSON. -/
def rowJson (b : Row String String String) : Json :=
  Json.mkObj
    [("id", b.id), ("webhook", b.webhook), ("scope", stringsJson b.scope),
     ("events", stringsJson b.kinds), ("since_seq", b.since),
     ("closed_seq", optJson (fun (n : Nat) => (n : Json)) b.closed)]

/-- Replays the subscription steps from nothing and answers the questions
against the final state. -/
def run (j : Json) : Except String Json := do
  let events ← (items j "steps").mapM parseStep
  let asked ← (items j "ask").mapM parseEvent
  let (outcomes, final) := trace State.initial events
  let fanout := final.fanout.reverse.map fun entry =>
    Json.mkObj [("outbox_event_id", entry.1), ("webhooks", stringsJson entry.2)]
  let answers := asked.map fun e =>
    Json.mkObj
      [("receivers", stringsJson (receivers final.log e)),
       ("live_receivers", stringsJson (liveReceivers final.deleted final.log e))]
  return Json.mkObj
    [("steps", listJson (outcomeJson refusalName) outcomes),
     ("next_seq", final.next),
     ("webhook_subscriptions", listJson rowJson final.log),
     ("unsettled", listJson eventJson final.pending),
     ("deleted_webhooks", stringsJson final.deleted.reverse),
     ("fanout", Json.arr fanout.toArray),
     ("answers", Json.arr answers.toArray)]

end OutboxMatching

/-! ## The command -/

namespace Outbox

open Hub.Control.Outbox

/-- The name of a refusal. -/
def refusalName : Refusal → String
  | .noSuchEvent => "noSuchEvent"
  | .alreadySettled => "alreadySettled"
  | .malformed => "malformed"
  | .attemptsExhausted => "attemptsExhausted"
  | .stillDeliverable => "stillDeliverable"
  | .alreadySubscribed => "alreadySubscribed"
  | .notSubscribed => "notSubscribed"

/-- One step of the input. -/
def parseStep (j : Json) : Except String (Event String) := do
  let op ← field String j "op"
  match op with
  | "commit" =>
    let discipline ←
      match fieldOr String j "discipline" "derived" with
      | "inline" => pure Discipline.inline
      | "derived" => pure Discipline.derived
      | other => throw s!"unknown audit discipline: {other}"
    return .commit discipline (fieldOr Bool j "wellFormed" true)
  | "drain" => return .drain (nat j "id")
  | "stumble" => return .stumble (nat j "id")
  | "poison" => return .poison (nat j "id")
  | "subscribe" => return .subscribe (← field String j "webhook")
  | "unsubscribe" => return .unsubscribe (← field String j "webhook")
  | "read" => return .read
  | "crash" => return .crash
  | other => throw s!"unknown outbox step: {other}"

/-- An outbox row as JSON. -/
def entryJson (e : Entry) : Json :=
  let (state, reason) : String × Json :=
    match e.status with
    | .pending => ("pending", Json.null)
    | .materialized => ("materialized", Json.null)
    | .dead .malformed => ("dead", "malformed")
    | .dead .exhausted => ("dead", "exhausted")
  let discipline : String :=
    match e.discipline with
    | .inline => "inline"
    | .derived => "derived"
  Json.mkObj
    [("event_id", e.id), ("audit_discipline", discipline),
     ("well_formed", Json.bool e.wellFormed), ("state", state), ("dead_reason", reason),
     ("attempts", e.attempts)]

/-- An audit record as JSON. -/
def auditJson (r : AuditRow) : Json :=
  let source : String :=
    match r.source with
    | .inline => "inline"
    | .derived => "derived"
    | .deadLetter => "deadLetter"
  Json.mkObj [("mutation", r.mutation), ("source", source)]

/-- An optional section of the input, replayed by its own function and added
to the output under the same key. -/
def section_ (j : Json) (key : String) (replay : Json → Except String Json) :
    Except String (List (String × Json)) :=
  match fieldOpt Json j key with
  | none | some Json.null => pure []
  | some input => do return [(key, ← replay input)]

/-- Replays outbox steps from nothing, and the retention and matching
sections when the input has them. -/
def run (j : Json) : Except String Json := do
  let retention ← section_ j "retention" (OutboxRetention.run auditJson)
  let matching ← section_ j "matching" OutboxMatching.run
  let tm : Timing :=
    ⟨fieldOr Nat (fieldOr Json j "timing" Json.null) "maxAttempts" Timing.standard.maxAttempts⟩
  let events ← (items j "steps").mapM parseStep
  let (outcomes, final) := trace tm State.initial events
  let deliveries := final.deliveries.reverse.map fun d =>
    Json.mkObj [("webhook", d.webhook), ("outbox_event_id", d.event)]
  return Json.mkObj
    ([("steps", listJson (outcomeJson refusalName) outcomes),
     ("topology_event_outbox", listJson entryJson final.outbox),
     ("audit_log", listJson auditJson final.audit.reverse),
     ("webhook_deliveries", Json.arr deliveries.toArray),
     ("webhooks", stringsJson final.hooks.reverse)] ++ retention ++ matching)

/-- The command this module adds to `hub-model`. -/
def commands : List Reference.Command := [("outbox", run)]

end Outbox

end Reference.Control
