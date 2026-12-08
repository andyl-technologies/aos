import Hub.Control.AuditComplete
import Reference.Control.Common
import Reference.Control.Outbox

/-!
# Reference command `method-class`: the class of every API method

```text
input:  {"methods":  [{"service": S, "method": S}, ...],
         "listing":  B,
         "manifest": [CLAIM, ...],
         "calls":    [STEP, ...],
         "timing":   {"maxAttempts": N}}
CLAIM:  {"service": S, "method": S,
         "exposure": "public" | "internal_controller",
         "durability": "read_only" | "durable",
         "class": {"class": CLASS, "pair": S, "outcome": OUTCOME, "event_kind": EVENT},
         "external_effects": B}
STEP:   {"op": "call", "service": S, "method": S, "wellFormed": B}
      | {"op": "drain" | "stumble" | "poison", "id": N}
      | {"op": "subscribe" | "unsubscribe", "webhook": S}
      | {"op": "read"} | {"op": "crash"}
output: {"methods":  [ROW | {"service": S, "method": S, "classified": false}, ...],
         "counts":   {"total": N, CLASS: N, ...},
         "manifest": {"conforms": B,
                      "missing": [{"service": S, "method": S, "class": CLASS}, ...],
                      "extra":   [{"service": S, "method": S, "class": CLASS}, ...],
                      "differs": [{"service": S, "method": S,
                                   "specification": CLAIM, "manifest": CLAIM}, ...]},
         "calls":    {"steps": [{"accepted": true} | {"accepted": false, "reason": S}, ...],
                      "call_log": [{"mutation": N, "service": S, "method": S, "class": CLASS,
                                    "audit_discipline": "inline" | "derived"}, ...],
                      "topology_event_outbox": [...],
                      "audit_log": [{"mutation": N, "source": S}, ...]}}
ROW:    {"service": S, "method": S, "classified": true, "class": CLASS,
         "pair": S | null, "outcome": OUTCOME | null,
         "admission": "opens" | "within" | "compare" | "content" | null,
         "replay": "frozenAction" | "scheduledJob" | null,
         "exposure": S, "durability": S, "external_effects": B,
         "protocol": S, "audit_discipline": "inline" | "derived" | null, "fields": [S, ...]}
CLASS:  "read" | "plan" | "apply" | "append_only_event" | "data_plane_write"
      | "controller_observation" | "operation_lifecycle" | "maintenance_replay"
      | "identity_ceremony"
OUTCOME: "immediate" | "operation" | "workflow"
EVENT:   "change_request_comment" | "change_request_review"
```

`methods` is the question's scope. Absent or empty, it is the whole table.
The output's `methods` lists the scope, one entry per queried method in the
order asked, unless `listing` is false. `counts` is always of the whole
table.

`manifest` is an implementation's classification in the shape of its own
manifest file. With it, the output's `manifest` reports the scope's methods
the manifest lacks (`missing`), the manifest's rows that name no method of
the whole table (`extra`), and the scope's methods the manifest describes
differently (`differs`, with both descriptions).

`calls` is replayed through `Hub.Control.AuditComplete` from nothing
committed. `call_log` and `audit_log` are oldest first; the outbox rows are
as in the `outbox` command. Reasons are `unclassified`,
`commitWithoutCall`, and the outbox's own. -/

open Lean

namespace Reference.Control

open Reference.Coordination (outcomeJson stringsJson)

namespace Method

open Hub.Control
open Hub.Control.Method

/-- The manifest name of a kind of class. -/
def kindName : Kind → String
  | .read => "read"
  | .plan => "plan"
  | .apply => "apply"
  | .appendOnly => "append_only_event"
  | .dataPlane => "data_plane_write"
  | .observation => "controller_observation"
  | .lifecycle => "operation_lifecycle"
  | .replay => "maintenance_replay"
  | .ceremony => "identity_ceremony"

/-- The manifest name of an exposure. -/
def exposureName : Exposure → String
  | .publicApi => "public"
  | .internalController => "internal_controller"

/-- The manifest name of a durability. -/
def durabilityName (durable : Bool) : String :=
  if durable then "durable" else "read_only"

/-- The manifest name of an apply outcome. -/
def outcomeName : Outcome → String
  | .immediate => "immediate"
  | .operation => "operation"
  | .workflow => "workflow"

/-- The manifest name of an append-only event. -/
def eventName : EventKind → String
  | .changeRequestComment => "change_request_comment"
  | .changeRequestReview => "change_request_review"

/-- The name of an admission kind. -/
def admissionName : Admission → String
  | .opens => "opens"
  | .within => "within"
  | .compare => "compare"
  | .content => "content"

/-- The name of a replay kind. -/
def replayName : Replay → String
  | .frozenAction => "frozenAction"
  | .scheduledJob => "scheduledJob"

/-- The name of a protocol. -/
def protocolName : Protocol → String
  | .readOnly => "readOnly"
  | .reviewedPlan => "reviewedPlan"
  | .planApply => "planApply"
  | .admission => "admission"
  | .session => "session"
  | .compareAndSwap => "compareAndSwap"
  | .contentAddress => "contentAddress"
  | .fencedControllerLease => "fencedControllerLease"
  | .idempotentCompareAndSwap => "idempotentCompareAndSwap"
  | .idempotentSession => "idempotentSession"
  | .namedJob => "namedJob"
  | .appendOnly => "appendOnly"
  | .presentedSecret => "presentedSecret"

/-- The name of a field kind. -/
def fieldName : Field → String
  | .planId => "planId"
  | .hash => "hash"
  | .key => "key"
  | .version => "version"
  | .lease => "lease"
  | .generation => "generation"
  | .observation => "observation"
  | .session => "session"
  | .secret => "secret"
  | .job => "job"
  | .digest => "digest"
  | .target => "target"
  | .payload => "payload"

/-- The name of an audit discipline. -/
def disciplineName : Outbox.Discipline → String
  | .inline => "inline"
  | .derived => "derived"

/-- A string that may be absent, as JSON. -/
def optString (value : Option String) : Json :=
  optJson Json.str value

/-- A row of the table as JSON. -/
def rowJson (r : Row) : Json :=
  let claim := r.claim
  let admission : Option String :=
    match r.cls with
    | .dataPlane admission => some (admissionName admission)
    | _ => none
  let replay : Option String :=
    match r.cls with
    | .replay kind => some (replayName kind)
    | _ => none
  let discipline : Option String :=
    if r.durable then some (disciplineName (AuditComplete.disciplineOf r.cls)) else none
  Json.mkObj
    [("service", r.service.name), ("method", r.method), ("classified", Json.bool true),
     ("class", kindName r.cls.kind), ("pair", optString claim.pair),
     ("outcome", optString (claim.outcome.map outcomeName)),
     ("admission", optString admission), ("replay", optString replay),
     ("exposure", exposureName r.exposure), ("durability", durabilityName r.durable),
     ("external_effects", Json.bool r.externalEffects),
     ("protocol", protocolName r.protocol),
     ("audit_discipline", optString discipline),
     ("fields", stringsJson (r.fields.map fieldName))]

/-- A claim in the shape of a manifest row. -/
def claimJson (c : Claim) : Json :=
  let details : List (String × Json) :=
    [("class", Json.str (kindName c.kind))] ++
      (c.pair.map fun pair => ("pair", Json.str pair)).toList ++
      (c.outcome.map fun outcome => ("outcome", Json.str (outcomeName outcome))).toList ++
      (c.eventKind.map fun kind => ("event_kind", Json.str (eventName kind))).toList
  Json.mkObj
    [("service", c.service), ("method", c.method), ("exposure", exposureName c.exposure),
     ("durability", durabilityName c.durable), ("class", Json.mkObj details),
     ("external_effects", Json.bool c.externalEffects)]

/-- The value with a name, among the values of a type. -/
def named {τ : Type} (what : String) (name : τ → String) (values : List τ) (text : String) :
    Except String τ :=
  match values.find? fun value => name value == text with
  | some value => pure value
  | none => throw s!"unknown {what}: {text}"

/-- One row of a manifest. -/
def parseClaim (j : Json) : Except String Claim := do
  let cls ← field Json j "class"
  let exposure ←
    named "exposure" exposureName [.publicApi, .internalController] (← field String j "exposure")
  let durable ←
    match ← field String j "durability" with
    | "durable" => pure true
    | "read_only" => pure false
    | other => throw s!"unknown durability: {other}"
  let kind ← named "class" kindName Kind.all (← field String cls "class")
  let outcome ← (fieldOpt String cls "outcome").mapM
    (named "outcome" outcomeName [.immediate, .operation, .workflow])
  let eventKind ← (fieldOpt String cls "event_kind").mapM
    (named "event kind" eventName [.changeRequestComment, .changeRequestReview])
  return {
    service := ← field String j "service"
    method := ← field String j "method"
    exposure, durable
    externalEffects := ← field Bool j "external_effects"
    kind
    pair := fieldOpt String cls "pair"
    outcome, eventKind }

/-- A queried method: its row, or that it is not classified. -/
def queryJson (service method : String) : Json :=
  match classify service method with
  | some row => rowJson row
  | none =>
    Json.mkObj [("service", service), ("method", method), ("classified", Json.bool false)]

/-- The number of rows of each class, and the total. -/
def countsJson : Json :=
  Json.mkObj <|
    ("total", (table.length : Json)) ::
      Kind.all.map fun kind => (kindName kind, (count table kind : Json))

/-- A comparison as JSON. -/
def comparisonJson (c : Comparison) : Json :=
  let brief (service method : String) (kind : Kind) : Json :=
    Json.mkObj [("service", service), ("method", method), ("class", kindName kind)]
  Json.mkObj
    [("conforms", Json.bool c.conforms),
     ("missing", listJson (fun (r : Row) => brief r.service.name r.method r.cls.kind) c.missing),
     ("extra", listJson (fun (k : Claim) => brief k.service k.method k.kind) c.extra),
     ("differs", listJson (fun (pair : Row × Claim) =>
        Json.mkObj
          [("service", pair.1.service.name), ("method", pair.1.method),
           ("specification", claimJson pair.1.claim), ("manifest", claimJson pair.2)])
        c.differs)]

/-- The name of a refusal. -/
def refusalName : AuditComplete.Refusal → String
  | .unclassified => "unclassified"
  | .commitWithoutCall => "commitWithoutCall"
  | .outbox why => Outbox.refusalName why

/-- One step of the `calls` input. -/
def parseStep (j : Json) : Except String (AuditComplete.Event String) := do
  match ← field String j "op" with
  | "call" =>
    return .call (← field String j "service") (← field String j "method")
      (fieldOr Bool j "wellFormed" true)
  | _ => return .background (← Outbox.parseStep j)

/-- A logged call as JSON. -/
def callJson (c : AuditComplete.Call) : Json :=
  Json.mkObj
    [("mutation", c.mutation), ("service", c.row.service.name), ("method", c.row.method),
     ("class", kindName c.row.cls.kind),
     ("audit_discipline", disciplineName (AuditComplete.disciplineOf c.row.cls))]

/-- Replays calls and outbox steps from nothing committed. -/
def replayJson (tm : Hub.Control.Outbox.Timing) (events : List (AuditComplete.Event String)) :
    Json :=
  let (outcomes, final) := AuditComplete.trace tm AuditComplete.State.initial events
  Json.mkObj
    [("steps", listJson (outcomeJson refusalName) outcomes),
     ("call_log", listJson callJson final.calls),
     ("topology_event_outbox", listJson Outbox.entryJson final.outbox.outbox),
     ("audit_log", listJson Outbox.auditJson final.outbox.audit.reverse)]

/-- Answers a question about the method table. -/
def run (j : Json) : Except String Json := do
  let queries ← (items j "methods").mapM fun query => do
    return ((← field String query "service"), (← field String query "method"))
  let scope : List Row :=
    if queries.isEmpty then table else queries.filterMap fun query => classify query.1 query.2
  let listing : List (String × Json) :=
    if fieldOr Bool j "listing" true then
      [("methods",
        if queries.isEmpty then listJson rowJson table
        else listJson (fun (query : String × String) => queryJson query.1 query.2) queries)]
    else []
  let manifest ←
    match fieldOpt (List Json) j "manifest" with
    | none => pure []
    | some claims => do
      let claims ← claims.mapM parseClaim
      pure [("manifest", comparisonJson (compare table scope claims))]
  let calls ←
    match fieldOpt (List Json) j "calls" with
    | none => pure []
    | some steps => do
      let tm : Hub.Control.Outbox.Timing :=
        ⟨fieldOr Nat (fieldOr Json j "timing" Json.null) "maxAttempts"
          Hub.Control.Outbox.Timing.standard.maxAttempts⟩
      pure [("calls", replayJson tm (← steps.mapM parseStep))]
  return Json.mkObj (listing ++ [("counts", countsJson)] ++ manifest ++ calls)

/-- The commands this module adds to `hub-model`. -/
def commands : List Reference.Command := [("method-class", run)]

end Method

end Reference.Control
