import Hub.Authority.Continuation
import Hub.Authority.Reclaim
import Hub.Authority.Reconcile
import Hub.Authority.System
import Hub.Authority.Verifier
import Reference.Json
import Reference.Run

/-!
# Reference commands: physical storage authority

`authority-admission`, `authority-ledger`, `authority-issuer`,
`authority-lease`, `authority-system`, `authority-session`, and
`authority-reclaim`. Each replays a list of steps through the model's own
definitions and prints what the model decided at every step, then the final
state. A refused step changes nothing and the replay continues, so one vector
can show a refusal and the work carrying on.

The shapes follow the implementation's pure transition core, so that its
functions can replay the same vectors: a journal transition is printed as an
explicit `expected` and `next` pair, a clock reading is
`{"observedAt": N, "uncertainty": N}`, and a decision is its admission state
with a number standing for its canonical digest.

Shared shapes:

```text
DECISION: {"state": "admitted" | "blocked" | "retired", "digest": N}
MARK:     {"generation": N, "state": S, "digest": N}
PUB:      {"generation": N, "state": S, "digest": N, "expectedGeneration": N,
           "expected": DECISION | null, "validUntil": N,
           "claims": [{"name": N, "owner": N}, ...]}
CLOCK:    {"observedAt": N, "uncertainty": N}
TIMING:   {"maxLifetime": N, "clockUncertainty": N, "dispatchPause": N,
           "requestLifetime": N, "futureSkew": N}
```

Absent numbers are zero, absent lists are empty, and `timing` defaults field
by field to `Hub.Authority.Timing.standard`.
-/

open Lean
open Hub.Authority

namespace Reference.Authority

/-! ## Shared readers and writers -/

/-- The name of an admission state. -/
def standingName : Standing → String
  | .admitted => "admitted"
  | .blocked => "blocked"
  | .retired => "retired"

/-- An admission state by name. -/
def parseStanding (name : String) : Except String Standing :=
  match name with
  | "admitted" => pure .admitted
  | "blocked" => pure .blocked
  | "retired" => pure .retired
  | other => throw s!"unknown admission state: {other}"

/-- A decision. -/
def parseDecision (j : Json) : Except String Decision := do
  return ⟨← parseStanding (← field String j "state"), nat j "digest"⟩

/-- An optional decision; `null` or absent means none. -/
def parseDecisionOpt (j : Json) (key : String) : Except String (Option Decision) :=
  match fieldOpt Json j key with
  | none | some Json.null => pure none
  | some value => some <$> parseDecision value

/-- A mark. -/
def parseMark (j : Json) : Except String Mark := do
  return ⟨nat j "generation", ← parseDecision j⟩

/-- An optional mark; `null` or absent means none. -/
def parseMarkOpt (j : Json) (key : String) : Except String (Option Mark) :=
  match fieldOpt Json j key with
  | none | some Json.null => pure none
  | some value => some <$> parseMark value

/-- A publication. -/
def parsePublication (j : Json) : Except String Publication := do
  let claims := (items j "claims").map fun c => (⟨nat c "name", nat c "owner"⟩ : Claim)
  return { generation := nat j "generation", decision := ← parseDecision j,
           expectedGeneration := nat j "expectedGeneration",
           expectedDecision := ← parseDecisionOpt j "expected", validUntil := nat j "validUntil",
           claims := claims }

/-- A clock reading. -/
def parseClock (j : Json) : Reading :=
  let c := fieldOr Json j "clock" Json.null
  ⟨nat c "observedAt", nat c "uncertainty"⟩

/-- The timing an input names, defaulting to the deployed constants. -/
def parseTiming (j : Json) : Timing :=
  let t := fieldOr Json j "timing" Json.null
  { maxLifetime := fieldOr Nat t "maxLifetime" Timing.standard.maxLifetime
    clockUncertainty := fieldOr Nat t "clockUncertainty" Timing.standard.clockUncertainty
    dispatchPause := fieldOr Nat t "dispatchPause" Timing.standard.dispatchPause
    requestLifetime := fieldOr Nat t "requestLifetime" Timing.standard.requestLifetime
    futureSkew := fieldOr Nat t "futureSkew" Timing.standard.futureSkew }

/-- The name of a purpose. -/
def purposeName : Purpose → String
  | .read => "read"
  | .write => "write"
  | .delete => "delete"

/-- A purpose by name. -/
def parsePurpose (name : String) : Except String Purpose :=
  match name with
  | "read" => pure .read
  | "write" => pure .write
  | "delete" => pure .delete
  | other => throw s!"unknown purpose: {other}"

/-- A list of purposes. -/
def parsePurposes (j : Json) (key : String) : Except String (List Purpose) :=
  (fieldOr (List String) j key []).mapM parsePurpose

/-- A decision as JSON. -/
def decisionJson (d : Decision) : Json :=
  Json.mkObj [("state", standingName d.standing), ("digest", d.digest)]

/-- A mark as JSON. -/
def markJson (m : Mark) : Json :=
  Json.mkObj [("generation", m.generation), ("state", standingName m.decision.standing),
    ("digest", m.decision.digest)]

/-- A reservation as JSON. -/
def claimJson (c : Claim) : Json :=
  Json.mkObj [("name", c.name), ("owner", c.owner)]

/-- A lease as JSON. -/
def leaseJson (l : Lease) : Json :=
  Json.mkObj [("generation", l.generation), ("state", standingName l.decision.standing),
    ("digest", l.decision.digest), ("cohort", l.cohort),
    ("purposes", listJson (fun p => Json.str (purposeName p)) l.purposes), ("keyId", l.keyId),
    ("issuedAt", l.issuedAt), ("notAfter", l.notAfter), ("sequence", l.sequence)]

/-- A lease. -/
def parseLease (j : Json) : Except String Lease := do
  return { generation := nat j "generation", decision := ← parseDecision j,
           cohort := nat j "cohort", purposes := ← parsePurposes j "purposes",
           keyId := nat j "keyId", issuedAt := nat j "issuedAt", notAfter := nat j "notAfter",
           sequence := nat j "sequence" }

/-- A refused step. -/
def refusedJson (reason : String) : Json :=
  Json.mkObj [("accepted", Json.bool false), ("reason", reason)]

/-! ## `authority-ledger`

```text
input:  {"timing": TIMING, "requests": [REQUEST, ...]}
REQUEST: {"op": "publish", "publication": PUB}
       | {"op": "deny", "publication": PUB, "expectedRemote": MARK | null}
       | {"op": "watermark"}
        each optionally with "issuedAt": N, "expiresAt": N, "now": N
output: {"answers": [{"verdict": "recorded" | "replayed" | "watermark", "watermark": MARK | null}
                   | {"verdict": "refused", "reason": S, "watermark": MARK | null}, ...],
         "receipts": [{"generation": N, "state": S, "digest": N, "denial": B,
                       "from": MARK | null}, ...],
         "reserved": [{"name": N, "owner": N}, ...]}
```

Replays requests against a ledger that starts empty. Every answer carries
the watermark after the request, which is always the latest head and never
the request's own generation. `receipts` lists the recorded generations
oldest first; `denial` says the receipt was made by a denial and `from` is
the watermark it was made from. A request that carries `expiresAt` is first
tested with `requestTimely` against the receiver's `now` and refused as
`untimely` if it fails. Other reasons are `malformed`, `notADenial`,
`replayDiffers`, `appliedWithoutDenial`, `denialReplayDiffers`,
`stalePredecessor`, `staleRemote`, `rollback`, `conflictingPredecessor`,
`retired`, and `reservationDiffers`. -/

namespace LedgerCommand

open Hub.Authority.Ledger

/-- The name of a refusal. -/
def refusalName : Refusal → String
  | .malformed => "malformed"
  | .notADenial => "notADenial"
  | .replayDiffers => "replayDiffers"
  | .appliedWithoutDenial => "appliedWithoutDenial"
  | .denialReplayDiffers => "denialReplayDiffers"
  | .stalePredecessor => "stalePredecessor"
  | .staleRemote => "staleRemote"
  | .rollback => "rollback"
  | .conflictingPredecessor => "conflictingPredecessor"
  | .retired => "retired"
  | .reservationDiffers => "reservationDiffers"

/-- A ledger request, or `none` for a watermark read. -/
def parseRequest (j : Json) : Except String (Option Request) := do
  let op ← field String j "op"
  match op with
  | "publish" => return some (.publish (← parsePublication (← field Json j "publication")))
  | "deny" =>
    return some (.deny (← parsePublication (← field Json j "publication"))
      (← parseMarkOpt j "expectedRemote"))
  | "watermark" => return none
  | other => throw s!"unknown ledger request: {other}"

/-- A receipt as JSON. -/
def receiptJson (r : Receipt) : Json :=
  Json.mkObj [("generation", r.mark.generation),
    ("state", standingName r.mark.decision.standing), ("digest", r.mark.decision.digest),
    ("denial", Json.bool r.bridged.isSome),
    ("from", optJson markJson (r.bridged.getD none))]

/-- An answer with the watermark after the request. -/
def answerJson (verdict : String) (reason : Option String) (s : State) : Json :=
  Json.mkObj ([("verdict", Json.str verdict)] ++
    (reason.map fun why => [("reason", Json.str why)]).getD [] ++
    [("watermark", optJson markJson s.head)])

/-- Processes one request: the answer and the ledger afterwards. -/
def answer (tm : Timing) (s : State) (j : Json) : Except String (Json × State) := do
  let timely :=
    match fieldOpt Nat j "expiresAt" with
    | some expires => requestTimely tm (nat j "now") (nat j "issuedAt") expires
    | none => true
  if !timely then
    return (answerJson "refused" (some "untimely") s, s)
  match ← parseRequest j with
  | none => return (answerJson "watermark" none s, s)
  | some req =>
    let next := apply s req
    match judge s req with
    | .ok .recorded => return (answerJson "recorded" none next, next)
    | .ok .replayed => return (answerJson "replayed" none next, next)
    | .error why => return (answerJson "refused" (some (refusalName why)) next, next)

/-- Replays requests in order. -/
def replay (tm : Timing) (s : State) : List Json → Except String (List Json × State)
  | [] => pure ([], s)
  | j :: rest => do
    let (out, next) ← answer tm s j
    let (outs, final) ← replay tm next rest
    return (out :: outs, final)

/-- Replays ledger requests. -/
def run (j : Json) : Except String Json := do
  let (answers, final) ← replay (parseTiming j) State.init (items j "requests")
  return Json.mkObj
    [("answers", Json.arr answers.toArray),
     ("receipts", listJson receiptJson final.receipts.reverse),
     ("reserved", listJson claimJson final.reserved.reverse)]

end LedgerCommand

/-! ## `authority-admission`

```text
input:  {"steps": [STEP, ...]}
STEP:   {"op": "decide", "expectedGeneration": N, "expected": DECISION | null,
         "decision": DECISION}
      | {"op": "publish", "publication": PUB}
      | {"op": "deny", "publication": PUB, "expectedRemote": MARK | null}
      | {"op": "acknowledge", "remote": MARK}
      | {"op": "adopt", "remote": MARK}
      | {"op": "backup"}
      | {"op": "restore", "index": N}
output: {"steps": [{"accepted": B, "reason": S, "ledger": S, "desired": N,
                    "acknowledged": MARK | null, "watermark": MARK | null,
                    "usable": B, "ackOnlyUsable": B}, ...],
         "revisions": [MARK, ...],
         "receipts": [MARK, ...],
         "images": N}
```

Replays the database's admission rows beside the ledger
(`Hub.Authority.Reconcile`), starting from nothing decided and nothing
published. After every step it prints the desired generation, the
acknowledgement, the ledger's fresh watermark, whether admission is `usable`
under the specified rule, and what the rejected acknowledgement-only rule
would say. `reason` is present for a refused step: `staleGeneration`,
`staleDecision`, `retired`, `watermarkDiffers`, `alreadyAgrees`,
`invalidGeneration`, `neverRecorded`, or `noSuchImage`. `ledger` is present
for `publish` and `deny` and is the ledger's verdict: `recorded`, `replayed`,
or `refused:` followed by the ledger's reason. `restore` takes the position
of a backup, newest first. `revisions` and `receipts` are oldest first. -/

namespace AdmissionCommand

open Hub.Authority.Reconcile

/-- The name of a refusal. -/
def refusalName : Refusal → String
  | .sql .staleGeneration => "staleGeneration"
  | .sql .staleDecision => "staleDecision"
  | .sql .retired => "retired"
  | .sql .watermarkDiffers => "watermarkDiffers"
  | .sql .alreadyAgrees => "alreadyAgrees"
  | .sql .invalidGeneration => "invalidGeneration"
  | .neverRecorded => "neverRecorded"
  | .noSuchImage => "noSuchImage"

/-- One step of the input. -/
def parseStep (j : Json) : Except String Event := do
  let op ← field String j "op"
  match op with
  | "decide" =>
    return .decide (nat j "expectedGeneration") (← parseDecisionOpt j "expected")
      (← parseDecision (← field Json j "decision"))
  | "publish" => return .publish (← parsePublication (← field Json j "publication"))
  | "deny" =>
    return .deny (← parsePublication (← field Json j "publication"))
      (← parseMarkOpt j "expectedRemote")
  | "acknowledge" => return .acknowledge (← parseMark (← field Json j "remote"))
  | "adopt" => return .adopt (← parseMark (← field Json j "remote"))
  | "backup" => return .backup
  | "restore" => return .restore (nat j "index")
  | other => throw s!"unknown admission step: {other}"

/-- The ledger's verdict on a message, for the steps that send one. -/
def ledgerVerdict (s : State) : Event → Option String
  | .publish p =>
    some (match Ledger.judge s.ledger (.publish p) with
      | .ok .recorded => "recorded"
      | .ok .replayed => "replayed"
      | .error why => "refused:" ++ LedgerCommand.refusalName why)
  | .deny p remote =>
    some (match Ledger.judge s.ledger (.deny p remote) with
      | .ok .recorded => "recorded"
      | .ok .replayed => "replayed"
      | .error why => "refused:" ++ LedgerCommand.refusalName why)
  | _ => none

/-- What is printed after a step. -/
def stepJson (verdict : Except Refusal Unit) (ledger : Option String) (s : State) : Json :=
  let head :=
    match verdict with
    | .ok () => [("accepted", Json.bool true)]
    | .error why => [("accepted", Json.bool false), ("reason", Json.str (refusalName why))]
  Json.mkObj (head ++ (ledger.map fun v => [("ledger", Json.str v)]).getD [] ++
    [("desired", toJson s.sql.desired), ("acknowledged", optJson markJson s.sql.acked),
     ("watermark", optJson markJson s.ledger.head), ("usable", Json.bool (usable s)),
     ("ackOnlyUsable", Json.bool (ackOnlyUsable s.sql))])

/-- Replays steps in order. -/
def replay (s : State) : List Event → List Json × State
  | [] => ([], s)
  | e :: rest =>
    let ledger := ledgerVerdict s e
    match step s e with
    | .ok next =>
      let (outs, final) := replay next rest
      (stepJson (.ok ()) ledger next :: outs, final)
    | .error why =>
      let (outs, final) := replay s rest
      (stepJson (.error why) ledger s :: outs, final)

/-- Replays admission steps. -/
def run (j : Json) : Except String Json := do
  let events ← (items j "steps").mapM parseStep
  let (outs, final) := replay State.init events
  return Json.mkObj
    [("steps", Json.arr outs.toArray),
     ("revisions", listJson markJson final.sql.revisions.reverse),
     ("receipts", listJson markJson (watermarks final.ledger).reverse),
     ("images", final.images.length)]

end AdmissionCommand

/-! ## `authority-issuer`

```text
input:  {"timing": TIMING, "used": B, "journal": JOURNAL | null, "steps": [STEP, ...]}
STEP:   {"op": "install", "publication": PUB, "clock": CLOCK}
      | {"op": "attach", "publication": PUB, "clock": CLOCK}
      | {"op": "publish", "publication": PUB, "clock": CLOCK}
      | {"op": "denyGap", "publication": PUB, "expectedRemote": MARK | null, "clock": CLOCK}
      | {"op": "issue", "head": MARK, "cohort": N, "purposes": [S, ...], "keyId": N,
         "requestedNotAfter": N, "clock": CLOCK, "lost": B}
      | {"op": "crash"}
      | {"op": "cutoff", "clock": CLOCK}
JOURNAL: {"generation": N, "state": S, "digest": N, "validUntil": N, "lastSequence": N,
          "largestIssuedExpiry": N, "clockFloor": N}
output: {"steps": [{"accepted": true, "transition": {"expected": JOURNAL | null, "next": JOURNAL},
                    "lease": LEASE | null, "returned": B}
                 | {"accepted": false, "reason": S}
                 | {"accepted": true, "journal": JOURNAL | null}
                 | {"cutoff": N, "reached": B}, ...],
         "journal": JOURNAL | null}
LEASE:  {"generation": N, "state": S, "digest": N, "cohort": N, "purposes": [S, ...],
         "keyId": N, "issuedAt": N, "notAfter": N, "sequence": N}
```

Replays commands against the issuer's journal. Every accepted command prints
the exact compare-and-swap it asks of storage, as the implementation's
`IssuerTransition` does, and the replay then continues from `next`. `install`
starts a journal where there is none; `used` is the authority's
reused-namespace flag. `attach` is `Hub.Authority.Continuation.attach`: it
continues the journal that is there, keeping its sequence and largest expiry,
and installs only where there is none and the namespace is unused. For `issue`, `lease` is the lease to sign. `lost`
marks a crash after the journal write and before the token is returned: the
transition still applies and `returned` is false. `crash` shows that a crash
leaves the journal as it is. `cutoff` reports the journal's admission cutoff
and whether the given reading has reached it. Reasons are `malformed`,
`retired`, `stalePredecessor`, `clock`, `notDenied`, `cutoffPending`,
`evidenceExpired`, `notADenial`, `staleRemote`, `rollback`,
`conflictingPredecessor`, `denied`, `notHead`, `noLifetime`,
`usedNamespace`, and `notInstalled` for a command sent before any
installation. -/

namespace IssuerCommand

open Hub.Authority.Issuer

/-- The name of a refusal. -/
def refusalName : Refusal → String
  | .malformed => "malformed"
  | .retired => "retired"
  | .stalePredecessor => "stalePredecessor"
  | .clock => "clock"
  | .notDenied => "notDenied"
  | .cutoffPending => "cutoffPending"
  | .evidenceExpired => "evidenceExpired"
  | .notADenial => "notADenial"
  | .staleRemote => "staleRemote"
  | .rollback => "rollback"
  | .conflictingPredecessor => "conflictingPredecessor"
  | .denied => "denied"
  | .notHead => "notHead"
  | .noLifetime => "noLifetime"
  | .usedNamespace => "usedNamespace"

/-- A journal as JSON. -/
def journalJson (j : Journal) : Json :=
  Json.mkObj [("generation", j.generation), ("state", standingName j.decision.standing),
    ("digest", j.decision.digest), ("validUntil", j.validUntil),
    ("lastSequence", j.lastSequence), ("largestIssuedExpiry", j.largestExpiry),
    ("clockFloor", j.clockFloor)]

/-- A journal. -/
def parseJournal (j : Json) : Except String Journal := do
  return { generation := nat j "generation", decision := ← parseDecision j,
           validUntil := nat j "validUntil", lastSequence := nat j "lastSequence",
           largestExpiry := nat j "largestIssuedExpiry", clockFloor := nat j "clockFloor" }

/-- A command to an installed issuer. -/
def parseCommand (op : String) (j : Json) : Except String Issuer.Command := do
  match op with
  | "publish" => return .publish (← parsePublication (← field Json j "publication")) (parseClock j)
  | "denyGap" =>
    return .denyGap (← parsePublication (← field Json j "publication"))
      (← parseMarkOpt j "expectedRemote") (parseClock j)
  | "issue" =>
    return .issue (← parseMark (← field Json j "head")) (nat j "cohort")
      (← parsePurposes j "purposes") (nat j "keyId") (nat j "requestedNotAfter") (parseClock j)
  | other => throw s!"unknown issuer step: {other}"

/-- An accepted transition as JSON. -/
def transitionJson (expected : Option Journal) (next : Journal) (lease : Option Lease)
    (returned : Bool) : Json :=
  Json.mkObj [("accepted", Json.bool true),
    ("transition", Json.mkObj [("expected", optJson journalJson expected),
      ("next", journalJson next)]),
    ("lease", optJson leaseJson lease), ("returned", Json.bool returned)]

/-- Processes one step: what is printed and the journal afterwards. -/
def answer (tm : Timing) (used : Bool) (current : Option Journal) (j : Json) :
    Except String (Json × Option Journal) := do
  let op ← field String j "op"
  match op, current with
  | "crash", _ =>
    return (Json.mkObj [("accepted", Json.bool true), ("journal", optJson journalJson current)],
      current)
  | "attach", _ =>
    match Continuation.attach tm current used (← parsePublication (← field Json j "publication"))
        (parseClock j) with
    | .ok next => return (transitionJson current next none false, some next)
    | .error why => return (refusedJson (refusalName why), current)
  | "install", _ =>
    match installInto tm current used (← parsePublication (← field Json j "publication"))
        (parseClock j) with
    | .ok next => return (transitionJson none next none false, some next)
    | .error why => return (refusedJson (refusalName why), current)
  | _, none => return (refusedJson "notInstalled", current)
  | "cutoff", some journal =>
    return (Json.mkObj [("cutoff", cutoff tm journal),
      ("reached", Json.bool (cutoffReached tm journal (parseClock j)))], current)
  | _, some journal =>
    match journal.run tm (← parseCommand op j) with
    | .ok out =>
      let returned := out.lease.isSome && !flag j "lost"
      return (transitionJson (some out.transition.expected) out.transition.next out.lease returned,
        some out.transition.next)
    | .error why => return (refusedJson (refusalName why), current)

/-- Replays steps in order. -/
def replay (tm : Timing) (used : Bool) (current : Option Journal) :
    List Json → Except String (List Json × Option Journal)
  | [] => pure ([], current)
  | j :: rest => do
    let (out, next) ← answer tm used current j
    let (outs, final) ← replay tm used next rest
    return (out :: outs, final)

/-- Replays issuer commands. -/
def run (j : Json) : Except String Json := do
  let start ←
    match fieldOpt Json j "journal" with
    | none | some Json.null => pure none
    | some value => some <$> parseJournal value
  let (outs, final) ← replay (parseTiming j) (flag j "used") start (items j "steps")
  return Json.mkObj [("steps", Json.arr outs.toArray), ("journal", optJson journalJson final)]

end IssuerCommand

/-! ## `authority-lease`

```text
input:  {"timing": TIMING, "floor": FLOOR | null, "steps": [STEP, ...]}
STEP:   {"op": "validate", "expected": COHORT, "lease": LEASE, "purpose": S, "clock": CLOCK}
      | {"op": "observeDenial", "head": MARK, "clock": CLOCK}
COHORT: {"generation": N, "state": S, "digest": N, "cohort": N, "purposes": [S, ...]}
FLOOR:  {"generation": N, "decision": DECISION | null, "sequence": N, "payload": LEASE | null,
         "denied": B, "retired": B, "clockFloor": N}
output: {"steps": [{"accepted": true, "floor": FLOOR} | {"accepted": false, "reason": S}, ...],
         "floor": FLOOR}
```

Validates leases and observed denials against one object guard's floor. An
accepted step prints the new floor, which the guard must persist before any
provider call, and the replay continues from it. An absent `floor` is that of
a newly qualified guard. `expected` is the independently configured cohort;
when absent it is taken from the lease. Reasons are `retired`,
`cohortMismatch`, `outOfScope`, `belowFloor`, `fork`, `denied`,
`sequenceRollback`, `sequenceFork`, `clock`, `untimely`, and `notADenial`. -/

namespace LeaseCommand

open Hub.Authority.Verifier

/-- The name of a refusal. -/
def refusalName : Refusal → String
  | .retired => "retired"
  | .cohortMismatch => "cohortMismatch"
  | .outOfScope => "outOfScope"
  | .belowFloor => "belowFloor"
  | .fork => "fork"
  | .denied => "denied"
  | .sequenceRollback => "sequenceRollback"
  | .sequenceFork => "sequenceFork"
  | .clock => "clock"
  | .untimely => "untimely"
  | .notADenial => "notADenial"

/-- A floor as JSON. -/
def floorJson (f : Floor) : Json :=
  Json.mkObj [("generation", f.generation), ("decision", optJson decisionJson f.decision),
    ("sequence", f.sequence), ("payload", optJson leaseJson f.payload),
    ("denied", Json.bool f.denied), ("retired", Json.bool f.retired),
    ("clockFloor", f.clockFloor)]

/-- A floor. -/
def parseFloor (j : Json) : Except String Floor := do
  let payload ←
    match fieldOpt Json j "payload" with
    | none | some Json.null => pure none
    | some value => some <$> parseLease value
  return { generation := nat j "generation", decision := ← parseDecisionOpt j "decision",
           sequence := nat j "sequence", payload := payload, denied := flag j "denied",
           retired := flag j "retired", clockFloor := nat j "clockFloor" }

/-- The configured cohort, or the lease's own when the input names none. -/
def parseExpected (j : Json) (lease : Lease) : Except String Cohort :=
  match fieldOpt Json j "expected" with
  | none | some Json.null => pure (cohortOf lease)
  | some value => do
    return ⟨nat value "generation", ← parseDecision value, nat value "cohort",
      ← parsePurposes value "purposes"⟩

/-- Processes one step: the model's verdict. -/
def decide (tm : Timing) (f : Floor) (j : Json) : Except String (Except Refusal Floor) := do
  let op ← field String j "op"
  match op with
  | "validate" =>
    let lease ← parseLease (← field Json j "lease")
    return validate tm f (← parseExpected j lease) lease
      (← parsePurpose (← field String j "purpose")) (parseClock j)
  | "observeDenial" => return observeDenial tm f (← parseMark (← field Json j "head")) (parseClock j)
  | other => throw s!"unknown lease step: {other}"

/-- Replays steps in order. -/
def replay (tm : Timing) (f : Floor) : List Json → Except String (List Json × Floor)
  | [] => pure ([], f)
  | j :: rest => do
    match ← decide tm f j with
    | .ok next =>
      let (outs, final) ← replay tm next rest
      return (Json.mkObj [("accepted", Json.bool true), ("floor", floorJson next)] :: outs, final)
    | .error why =>
      let (outs, final) ← replay tm f rest
      return (refusedJson (refusalName why) :: outs, final)

/-- Validates leases against a guard floor. -/
def run (j : Json) : Except String Json := do
  let start ←
    match fieldOpt Json j "floor" with
    | none | some Json.null => pure (Floor.fresh 0)
    | some value => parseFloor value
  let (outs, final) ← replay (parseTiming j) start (items j "steps")
  return Json.mkObj [("steps", Json.arr outs.toArray), ("floor", floorJson final)]

end LeaseCommand

/-! ## `authority-system`

```text
input:  {"timing": TIMING, "rules": RULES, "steps": [STEP, ...]}
RULES:  {"ordered": B, "freshWatermark": B, "requireCutoff": B, "persistFirst": B,
         "durableFloor": B}                       each defaults to true
STEP:   database and ledger
        {"op": "decide", "expectedGeneration": N, "expected": DECISION | null, "decision": DECISION}
      | {"op": "publish", "publication": PUB}
      | {"op": "deny", "publication": PUB, "expectedRemote": MARK | null}
      | {"op": "probe"} | {"op": "answer", "nonce": N}
      | {"op": "acknowledge", "nonce": N, "remote": MARK}
      | {"op": "adopt", "nonce": N, "remote": MARK}
      | {"op": "reconcilerCrash"} | {"op": "backup"}
      | {"op": "restore", "index": N} | {"op": "expire", "index": N}
      | {"op": "pruneLedger", "below": N} | {"op": "pruneSql", "below": N}
        issuer, other guards, and time
      | {"op": "elapse", "seconds": N}
      | {"op": "issuerPublish", "publication": PUB, "clock": CLOCK}
      | {"op": "issuerDenyGap", "publication": PUB, "expectedRemote": MARK | null, "clock": CLOCK}
      | {"op": "issue", "head": MARK, "cohort": N, "purposes": [S, ...], "keyId": N,
         "requestedNotAfter": N, "clock": CLOCK}
      | {"op": "release", "lease": LEASE} | {"op": "issuerCrash"}
      | {"op": "check", "lease": LEASE, "clock": CLOCK}
      | {"op": "guardDispatch", "generation": N, "notAfter": N, "checkedAt": N}
      | {"op": "forceOpen", "publication": PUB, "clock": CLOCK}
      | {"op": "leak", "requestedNotAfter": N, "clock": CLOCK}
        this key's guard
      | {"op": "begin", "lease": LEASE, "clock": CLOCK, "id": N, "kind": KIND}
      | {"op": "dispatch"} | {"op": "land", "attempt": N} | {"op": "drop", "attempt": N}
      | {"op": "keyAcknowledge"} | {"op": "settle"} | {"op": "keyCrash"}
      | {"op": "advance", "elapsed": N}
      | {"op": "observeDenial", "head": MARK, "clock": CLOCK} | {"op": "forget"}
KIND:   {"put": {"digest": N, "size": N}} | {"delete": N}
output: {"steps": [{"accepted": B, "reason": S, "ledger": S, "usable": B,
                    "ackOnlyUsable": B, "watermark": MARK | null, "acknowledged": MARK | null, "issuer": MARK,
                    "cutoff": N, "instant": N}, ...],
         "revisions": [MARK, ...], "receipts": [MARK, ...], "recorded": [MARK, ...],
         "images": N, "journal": JOURNAL, "issued": [LEASE, ...],
         "dispatches": [{"generation": N, "notAfter": N, "sentAt": N}, ...],
         "openings": [{"generation": N, "openedAt": N}, ...],
         "floor": FLOOR, "history": [N, ...], "mutations": [N, ...], "pending": B}
```

Replays `Hub.Authority.System`: the database, the ledger, the issuer with its
leases, one key's guard, and time, from a freshly installed authority
(generation one, blocked, in all three stores). `rules` switches rules off
for the counterexample vectors; the specified rules are all true. After each
step: whether it was accepted, the reason if not, the ledger's verdict for a
message to the ledger, whether admission is usable (and what the rejected
acknowledgement-only rule of `authority-admission` would say), the ledger's watermark,
the database's acknowledgement, the issuer journal's mark and cutoff, and the
true instant. Lists are oldest first.

Reasons: a database reason of `authority-admission`; an issuer journal reason
of `authority-issuer`; `issuerRefused` (the issuer's step guard failed for
another cause: an unqualified reading, a lease not prepared or not returned,
an expired lease, a dispatch after the pause, or a step the rules forbid);
`notRecorded`; `unknownNonce`; `emptyLedger`; `staleWatermark`;
`issuerBehind`; `noSuchImage`; `aboveIssuer`; `aboveHead`; `unacknowledged`;
a lease reason of `authority-lease`; a key guard reason (`busy`, `terminal`,
`finished`, `stale`, `noIntent`, `alreadyDispatched`, `notRunning`,
`noFlight`, `tooLate`, `noReply`, `noReceipt`, `changed`, `tooEarly`,
`notFinished`, `alreadyReleased`, `notReleased`); `needsLease`;
`durableFloor`; and `noCheck`. -/

namespace SystemCommand

open Hub.Authority.System

/-- The name of a key guard refusal. -/
def effectRefusalName : Hub.Effect.Refusal → String
  | .busy => "busy"
  | .terminal => "terminal"
  | .finished => "finished"
  | .stale => "stale"
  | .noIntent => "noIntent"
  | .alreadyDispatched => "alreadyDispatched"
  | .notRunning => "notRunning"
  | .noFlight => "noFlight"
  | .tooLate => "tooLate"
  | .noReply => "noReply"
  | .noReceipt => "noReceipt"
  | .changed => "changed"
  | .tooEarly => "tooEarly"
  | .notFinished => "notFinished"
  | .alreadyReleased => "alreadyReleased"
  | .notReleased => "notReleased"

/-- The name of a refusal. -/
def refusalName : Refusal → String
  | .control (.sql why) => AdmissionCommand.refusalName (.sql why)
  | .control (.issuer (some why)) => IssuerCommand.refusalName why
  | .control (.issuer none) => "issuerRefused"
  | .control .notRecorded => "notRecorded"
  | .control .unknownNonce => "unknownNonce"
  | .control .emptyLedger => "emptyLedger"
  | .control .staleWatermark => "staleWatermark"
  | .control .issuerBehind => "issuerBehind"
  | .control .noSuchImage => "noSuchImage"
  | .control .aboveIssuer => "aboveIssuer"
  | .control .aboveHead => "aboveHead"
  | .control .unacknowledged => "unacknowledged"
  | .key (.lease why) => LeaseCommand.refusalName why
  | .key (.guard why) => effectRefusalName why
  | .key .needsLease => "needsLease"
  | .key .durable => "durableFloor"
  | .noCheck => "noCheck"
  | .joint => "joint"

/-- The rules an input names; each defaults to the specified rule. -/
def parseRules (j : Json) : Rules :=
  let r := fieldOr Json j "rules" Json.null
  { control :=
      { ordered := fieldOr Bool r "ordered" true
        freshWatermark := fieldOr Bool r "freshWatermark" true
        issuer := ⟨fieldOr Bool r "requireCutoff" true, fieldOr Bool r "persistFirst" true⟩ }
    durableFloor := fieldOr Bool r "durableFloor" true }

/-- What a key operation does. -/
def parseKind (j : Json) : Except String Hub.Effect.Kind :=
  match fieldOpt Json j "put" with
  | none | some Json.null =>
    match fieldOpt Nat j "delete" with
    | some reviewed => pure (.delete reviewed)
    | none => throw "kind needs put or delete"
  | some body => pure (.put ⟨nat body "digest", nat body "size"⟩)

/-- One step of the input. -/
def parseStep (j : Json) : Except String Event := do
  let op ← field String j "op"
  let pub := do parsePublication (← field Json j "publication")
  let issuer (e : Revocation.Event) : Event := .control (.issuer e)
  let guard (e : Hub.Effect.Event) : Event := .key (.guard e)
  match op with
  | "decide" =>
    return .control (.decide (nat j "expectedGeneration") (← parseDecisionOpt j "expected")
      (← parseDecision (← field Json j "decision")))
  | "publish" => return .control (.publish (← pub))
  | "deny" => return .control (.deny (← pub) (← parseMarkOpt j "expectedRemote"))
  | "probe" => return .control .probe
  | "answer" => return .control (.answer (nat j "nonce"))
  | "acknowledge" =>
    return .control (.acknowledge (nat j "nonce") (← parseMark (← field Json j "remote")))
  | "adopt" => return .control (.adopt (nat j "nonce") (← parseMark (← field Json j "remote")))
  | "reconcilerCrash" => return .control .reconcilerCrash
  | "backup" => return .control .backup
  | "restore" => return .control (.restore (nat j "index"))
  | "expire" => return .control (.expire (nat j "index"))
  | "pruneLedger" => return .control (.pruneLedger (nat j "below"))
  | "pruneSql" => return .control (.pruneSql (nat j "below"))
  | "elapse" => return issuer (.elapse (nat j "seconds"))
  | "issuerPublish" => return issuer (.command (.publish (← pub) (parseClock j)))
  | "issuerDenyGap" =>
    return issuer (.command (.denyGap (← pub) (← parseMarkOpt j "expectedRemote") (parseClock j)))
  | "issue" => return issuer (.command (← IssuerCommand.parseCommand "issue" j))
  | "release" => return issuer (.release (← parseLease (← field Json j "lease")))
  | "issuerCrash" => return issuer .crash
  | "check" => return issuer (.check (← parseLease (← field Json j "lease")) (parseClock j))
  | "guardDispatch" =>
    return issuer (.dispatch ⟨nat j "generation", nat j "notAfter", nat j "checkedAt"⟩)
  | "forceOpen" => return issuer (.forceOpen (← pub) (parseClock j))
  | "leak" => return issuer (.leak (nat j "requestedNotAfter") (parseClock j))
  | "begin" =>
    let lease ← parseLease (← field Json j "lease")
    return .begin (← LeaseCommand.parseExpected j lease) lease (parseClock j) (nat j "id")
      (← parseKind (← field Json j "kind"))
  | "dispatch" => return .dispatch
  | "land" => return guard (.land (nat j "attempt"))
  | "drop" => return guard (.drop (nat j "attempt"))
  | "keyAcknowledge" => return guard .acknowledge
  | "settle" => return guard .settle
  | "keyCrash" => return guard .crash
  | "advance" => return guard (.advance (nat j "elapsed"))
  | "observeDenial" =>
    return .key (.observeDenial (← parseMark (← field Json j "head")) (parseClock j))
  | "forget" => return .key .forget
  | other => throw s!"unknown system step: {other}"

/-- The ledger's verdict on a message, for the steps that send one. -/
def ledgerVerdict (s : State) : Event → Option String
  | .control (.publish p) =>
    AdmissionCommand.ledgerVerdict ⟨s.control.sql, s.control.ledger, []⟩ (.publish p)
  | .control (.deny p remote) =>
    AdmissionCommand.ledgerVerdict ⟨s.control.sql, s.control.ledger, []⟩ (.deny p remote)
  | _ => none

/-- What is printed after a step. -/
def stepJson (tm : Timing) (why : Option Refusal) (ledger : Option String) (s : State) : Json :=
  let head :=
    match why with
    | none => [("accepted", Json.bool true)]
    | some reason => [("accepted", Json.bool false), ("reason", Json.str (refusalName reason))]
  Json.mkObj (head ++ (ledger.map fun v => [("ledger", Json.str v)]).getD [] ++
    [("usable", Json.bool (Control.usable s.control)),
     ("ackOnlyUsable", Json.bool (Reconcile.ackOnlyUsable s.control.sql)),
     ("watermark", optJson markJson s.control.ledger.head),
     ("acknowledged", optJson markJson s.control.sql.acked),
     ("issuer", markJson s.control.issuer.journal.mark),
     ("cutoff", toJson (Issuer.cutoff tm s.control.issuer.journal)),
     ("instant", toJson s.control.issuer.instant)])

/-- Replays steps in order. -/
def replay (cfg : Hub.Effect.Timing) (tm : Timing) (rules : Rules) (s : State) :
    List Event → List Json × State
  | [] => ([], s)
  | e :: rest =>
    let ledger := ledgerVerdict s e
    match step cfg tm rules s e with
    | .ok next =>
      let (outs, final) := replay cfg tm rules next rest
      (stepJson tm none ledger next :: outs, final)
    | .error why =>
      let (outs, final) := replay cfg tm rules s rest
      (stepJson tm (some why) ledger s :: outs, final)

/-- Replays the composite. -/
def run (j : Json) : Except String Json := do
  let tm := parseTiming j
  let events ← (items j "steps").mapM parseStep
  let (outs, final) := replay Hub.Effect.Timing.standard tm (parseRules j) State.init events
  let issuer := final.control.issuer
  return Json.mkObj
    [("steps", Json.arr outs.toArray),
     ("revisions", listJson markJson final.control.sql.revisions.reverse),
     ("receipts", listJson markJson (Reconcile.watermarks final.control.ledger).reverse),
     ("recorded", listJson markJson final.control.recorded.reverse),
     ("images", final.control.images.length),
     ("journal", IssuerCommand.journalJson issuer.journal),
     ("issued", listJson leaseJson issuer.issued.reverse),
     ("dispatches", listJson (fun (d : Revocation.Dispatch) =>
        Json.mkObj [("generation", d.generation), ("notAfter", d.notAfter), ("sentAt", d.sentAt)])
        issuer.dispatches.reverse),
     ("openings", listJson (fun (a : Revocation.Opening) =>
        Json.mkObj [("generation", a.generation), ("openedAt", a.openedAt)])
        issuer.openings.reverse),
     ("floor", LeaseCommand.floorJson final.key.verifier.floor),
     ("history", listJson (fun (g : Nat) => toJson g) final.key.verifier.history.reverse),
     ("mutations", listJson (fun (g : Nat) => toJson g) final.key.mutations.reverse),
     ("pending", Json.bool final.key.effect.pending.isSome)]

end SystemCommand

/-! ## `authority-session`

```text
input:  {"timing": TIMING, "rules": {"requireResolution": B}, "steps": [STEP, ...]}
STEP:   {"op": "elapse", "seconds": N}
      | {"op": "publish" | "denyGap" | "issue", ...}       as in `authority-issuer`
      | {"op": "shutdown"} | {"op": "crash"} | {"op": "blindStart"}
      | {"op": "start", "clock": CLOCK} | {"op": "recover", "clock": CLOCK}
output: {"steps": [{"accepted": B, "reason": S, "session": N, "serving": B, "clean": B,
                    "ceiling": N, "instant": N, "journal": JOURNAL}, ...],
         "signed": [{"session": N, "lease": LEASE}, ...]}
```

Replays `Hub.Authority.Continuation`: the issuer's journal with its clock
session, from a freshly installed issuer serving in session zero.
`requireResolution` defaults to true. Reasons are `notServing`,
`alreadyServing`, `unqualifiedClock`, `uncleanSession`, `cleanSession`,
`clock`, `beforeRecordedExpiry`, `resolutionRequired`, and the journal's
reasons of `authority-issuer`. `signed` lists every lease committed, oldest
first, with the session it was issued in. -/

namespace SessionCommand

open Hub.Authority.Continuation

/-- The name of a refusal. -/
def refusalName : Refusal → String
  | .notServing => "notServing"
  | .alreadyServing => "alreadyServing"
  | .unqualifiedClock => "unqualifiedClock"
  | .journal why => IssuerCommand.refusalName why
  | .uncleanSession => "uncleanSession"
  | .cleanSession => "cleanSession"
  | .clock => "clock"
  | .beforeRecordedExpiry => "beforeRecordedExpiry"
  | .resolutionRequired => "resolutionRequired"

/-- One step of the input. -/
def parseStep (j : Json) : Except String Event := do
  let op ← field String j "op"
  match op with
  | "elapse" => return .elapse (nat j "seconds")
  | "shutdown" => return .shutdown
  | "crash" => return .crash
  | "blindStart" => return .blindStart
  | "start" => return .start (parseClock j)
  | "recover" => return .recover (parseClock j)
  | other => return .command (← IssuerCommand.parseCommand other j)

/-- What is printed after a step. -/
def stepJson (why : Option Refusal) (s : State) : Json :=
  let head :=
    match why with
    | none => [("accepted", Json.bool true)]
    | some reason => [("accepted", Json.bool false), ("reason", Json.str (refusalName reason))]
  Json.mkObj (head ++
    [("session", toJson s.session), ("serving", Json.bool s.serving), ("clean", Json.bool s.clean),
     ("ceiling", toJson s.ceiling), ("instant", toJson s.instant),
     ("journal", IssuerCommand.journalJson s.journal)])

/-- Replays steps in order. -/
def replay (tm : Timing) (policy : Policy) (s : State) : List Event → List Json × State
  | [] => ([], s)
  | e :: rest =>
    match step tm policy s e with
    | .ok next =>
      let (outs, final) := replay tm policy next rest
      (stepJson none next :: outs, final)
    | .error why =>
      let (outs, final) := replay tm policy s rest
      (stepJson (some why) s :: outs, final)

/-- Replays the issuer's clock sessions. -/
def run (j : Json) : Except String Json := do
  let rules := fieldOr Json j "rules" Json.null
  let events ← (items j "steps").mapM parseStep
  let (outs, final) :=
    replay (parseTiming j) ⟨fieldOr Bool rules "requireResolution" true⟩ State.init events
  return Json.mkObj
    [("steps", Json.arr outs.toArray),
     ("signed", listJson (fun (x : Signed) =>
        Json.mkObj [("session", x.session), ("lease", leaseJson x.lease)]) final.signed.reverse)]

end SessionCommand

/-! ## `authority-reclaim`

```text
input:  {"timing": TIMING, "store": {"journal": JOURNAL, "receipts": [MARK, ...]},
         "steps": [STEP, ...], "keys": [KEYSTEP, ...]}
STEP:   {"op": "publish" | "denyGap" | "issue", ...}       as in `authority-issuer`
      | {"op": "prune", "below": N}
KEYSTEP: {"op": "elapse", "seconds": N} | {"op": "sign", "notAfter": N} | {"op": "receipt"}
       | {"op": "dropReceipt", "index": N} | {"op": "rotate"}
       | {"op": "pruneKey", "keyId": N, "clock": CLOCK}
output: {"steps": [{"reply": "replayed" | "applied" | "refused" | "pruned", "reason": S,
                    "journal": JOURNAL, "receipts": [MARK, ...]}, ...],
         "keys": [{"accepted": B, "current": KEY, "retired": [KEY, ...], "receipts": [N, ...],
                   "instant": N}, ...]}
KEY:    {"keyId": N, "lastExpiry": N}
```

Replays `Hub.Authority.Reclaim`. `steps` runs commands against the issuer's
storage (its journal and the receipts of the control operations it applied)
and prunes receipts; each answer shows whether a retained receipt answered
the command, the journal applied it, or the journal refused it. `keys` runs
the published key record from an issuer with one key: signing raises the
current key's largest expiry, `rotate` retires it, and `pruneKey` is accepted
only for a retired key whose largest expiry the reading's lower bound has
reached and which no retained receipt names. Receipts are newest first. -/

namespace ReclaimCommand

open Hub.Authority.Reclaim

/-- Processes one store step. -/
def answer (tm : Timing) (st : Store) (j : Json) : Except String (Json × Store) := do
  let op ← field String j "op"
  let shown (reply : String) (reason : Option String) (next : Store) : Json :=
    Json.mkObj ([("reply", Json.str reply)] ++
      (reason.map fun why => [("reason", Json.str why)]).getD [] ++
      [("journal", IssuerCommand.journalJson next.journal),
       ("receipts", listJson markJson next.receipts)])
  if op == "prune" then
    let next := st.prune (nat j "below")
    return (shown "pruned" none next, next)
  let c ← IssuerCommand.parseCommand op j
  let next := st.apply tm c
  match st.reply tm c with
  | .replayed => return (shown "replayed" none next, next)
  | .applied _ => return (shown "applied" none next, next)
  | .refused why => return (shown "refused" (some (IssuerCommand.refusalName why)) next, next)

/-- Replays store steps in order. -/
def replay (tm : Timing) (st : Store) : List Json → Except String (List Json)
  | [] => pure []
  | j :: rest => do
    let (out, next) ← answer tm st j
    return out :: (← replay tm next rest)

/-- One step of the key record. -/
def parseKeyStep (j : Json) : Except String KeyEvent := do
  let op ← field String j "op"
  match op with
  | "elapse" => return .elapse (nat j "seconds")
  | "sign" => return .sign (nat j "notAfter")
  | "receipt" => return .receipt
  | "dropReceipt" => return .dropReceipt (nat j "index")
  | "rotate" => return .rotate
  | "pruneKey" => return .prune (nat j "keyId") (parseClock j)
  | other => throw s!"unknown key step: {other}"

/-- A key record as JSON. -/
def keyJson (k : KeyRecord) : Json :=
  Json.mkObj [("keyId", k.keyId), ("lastExpiry", k.lastExpiry)]

/-- Replays key steps in order. A refused step changes nothing. -/
def replayKeys (s : Keys) : List KeyEvent → List Json
  | [] => []
  | e :: rest =>
    let accepted := decide (s.Allowed e)
    let next := if accepted then s.apply e else s
    Json.mkObj [("accepted", Json.bool accepted), ("current", keyJson next.current),
      ("retired", listJson keyJson next.retired),
      ("receipts", listJson (fun (k : Nat) => toJson k) next.receipts),
      ("instant", toJson next.instant)] :: replayKeys next rest

/-- Replays the reclaim rules. -/
def run (j : Json) : Except String Json := do
  let store := fieldOr Json j "store" Json.null
  let journal ←
    match fieldOpt Json store "journal" with
    | none | some Json.null => pure (⟨1, ⟨.blocked, 0⟩, 0, 0, 0, 0⟩ : Issuer.Journal)
    | some value => IssuerCommand.parseJournal value
  let receipts ← (items store "receipts").mapM parseMark
  let steps ← replay (parseTiming j) ⟨journal, receipts⟩ (items j "steps")
  let keys ← (items j "keys").mapM parseKeyStep
  return Json.mkObj
    [("steps", Json.arr steps.toArray), ("keys", Json.arr (replayKeys Keys.init keys).toArray)]

end ReclaimCommand

/-- The commands this module adds to `hub-model`. -/
def commands : List Reference.Command :=
  [("authority-admission", AdmissionCommand.run), ("authority-ledger", LedgerCommand.run),
   ("authority-issuer", IssuerCommand.run), ("authority-lease", LeaseCommand.run),
   ("authority-system", SystemCommand.run), ("authority-session", SessionCommand.run),
   ("authority-reclaim", ReclaimCommand.run)]

end Reference.Authority
