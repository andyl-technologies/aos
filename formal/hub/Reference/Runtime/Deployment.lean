import Hub.Runtime.Topology
import Hub.Runtime.Startup
import Hub.Runtime.Evidence
import Reference.Coordination
import Reference.Runtime.EdgeCache
import Reference.Json
import Reference.Run

/-!
# Reference commands: deployment admissibility

The `deployment` and `mechanism-evidence` commands of the runtime area: the
admissibility rule on a strength table, and the same rule on the
classification derived from the evidence a build presents. The command
table is in `Reference.Runtime`.
-/

open Lean

namespace Reference.Runtime

open Reference.Coordination (strings stringsJson)

/-! ## `deployment`

```text
input:  {"build": "specified" | "reported",
         "overrides": [{"database": DB, "mechanism": MECH, "strength": STRENGTH}, ...],
         "mode": MODE, "database": DB, "localFiles": B,
         "needs": {"protocol": N, "capabilities": [CAP, ...], "consoleAsset": N | null},
         "peer": {"protocols": [N, ...], "capabilities": [CAP, ...], "consoleAsset": N | null}
                 | null}
MODE:     "native" | "replicated" | "workerOnly" | "hybrid"
DB:       "sqlite" | "postgres" | "mysql" | "durableObject"
STRENGTH: "fenced" | "admissionOnly" | "processLocal" | "missing"
CAP:      "storageWork" | "metadataBatch" | "gcIncarnation"
output: {"admissible": B, "shape": [S, ...], "offenders": [MECH, ...],
         "mechanisms": [{"mechanism": MECH, "role": "exclusion" | "optimization",
                         "inPlay": B, "strength": STRENGTH}, ...],
         "pairing": "ready" | "unreachable" | "protocol" | "capability:CAP" | "console"
                    | "notRequired"}
```

`build` defaults to `specified`; each override replaces the strength of one
mechanism on one database. `admissible` is `Topology.admissible`, `shape`
and `offenders` are why not. `pairing` is `Startup.pair` on `needs` and
`peer` in hybrid mode and `notRequired` otherwise. MECH is one of
`publishLease`, `controllerLease`, `scanClaim`, `jobClaim`, `queueExecution`,
`keyGuard`, `ingressNonce`, `egressNonce`, `localDeleteLock`,
`snapshotMutex`, `rateLimiter`, `packValidationGate`, `reaperCursor`,
`inventoryContinuation`. -/

namespace Deployment

open Hub.Runtime.Topology
open Hub.Runtime.Startup (Capability Needs Peer PairRefusal)

/-- The name of a mechanism. -/
def mechanismName : Mechanism → String
  | .publishLease => "publishLease"
  | .controllerLease => "controllerLease"
  | .scanClaim => "scanClaim"
  | .jobClaim => "jobClaim"
  | .queueExecution => "queueExecution"
  | .keyGuard => "keyGuard"
  | .ingressNonce => "ingressNonce"
  | .egressNonce => "egressNonce"
  | .localDeleteLock => "localDeleteLock"
  | .snapshotMutex => "snapshotMutex"
  | .rateLimiter => "rateLimiter"
  | .packValidationGate => "packValidationGate"
  | .reaperCursor => "reaperCursor"
  | .inventoryContinuation => "inventoryContinuation"

/-- The name of a strength. -/
def strengthName : Strength → String
  | .fenced => "fenced"
  | .admissionOnly => "admissionOnly"
  | .processLocal => "processLocal"
  | .missing => "missing"

/-- The name of a shape problem. -/
def shapeName : ShapeProblem → String
  | .unsupportedDatabase => "unsupportedDatabase"
  | .sharedLocalFiles => "sharedLocalFiles"

/-- A mode by name. -/
def parseMode : String → Except String Mode
  | "native" => .ok .native
  | "replicated" => .ok .replicated
  | "workerOnly" => .ok .workerOnly
  | "hybrid" => .ok .hybrid
  | other => .error s!"unknown mode: {other}"

/-- A database by name. -/
def parseDatabase : String → Except String Database
  | "sqlite" => .ok .sqlite
  | "postgres" => .ok .postgres
  | "mysql" => .ok .mysql
  | "durableObject" => .ok .durableObject
  | other => .error s!"unknown database: {other}"

/-- A strength by name. -/
def parseStrength (name : String) : Except String Strength :=
  match [Strength.fenced, .admissionOnly, .processLocal, .missing].find?
      (fun s => strengthName s == name) with
  | some s => .ok s
  | none => .error s!"unknown strength: {name}"

/-- A mechanism by name. -/
def parseMechanism (name : String) : Except String Mechanism :=
  match Mechanism.all.find? (fun m => mechanismName m == name) with
  | some m => .ok m
  | none => .error s!"unknown mechanism: {name}"

/-- A capability by name. -/
def parseCapability : String → Except String Capability
  | "storageWork" => .ok .storageWork
  | "metadataBatch" => .ok .metadataBatch
  | "gcIncarnation" => .ok .gcIncarnation
  | other => .error s!"unknown capability: {other}"

/-- The name of a capability. -/
def capabilityName : Capability → String
  | .storageWork => "storageWork"
  | .metadataBatch => "metadataBatch"
  | .gcIncarnation => "gcIncarnation"

/-- The name of a pairing verdict. -/
def pairName : Option PairRefusal → String
  | none => "ready"
  | some .unreachable => "unreachable"
  | some .protocol => "protocol"
  | some (.capability c) => s!"capability:{capabilityName c}"
  | some .console => "console"

/-- The build an input names, with its overrides applied. -/
def parseBuild (j : Json) : Except String Build := do
  let base ← match fieldOr String j "build" "specified" with
    | "specified" => pure Build.specified
    | "reported" => pure Build.reported
    | other => throw s!"unknown build: {other}"
  let overrides ← (items j "overrides").mapM fun o => do
    let database ← parseDatabase (← field String o "database")
    let mechanism ← parseMechanism (← field String o "mechanism")
    let strength ← parseStrength (← field String o "strength")
    pure (database, mechanism, strength)
  return fun database m =>
    match overrides.find? (fun o => o.1 == database && o.2.1 == m) with
    | some o => o.2.2
    | none => base database m

/-- Evaluates the admissibility rule and the pairing check. -/
def run (j : Json) : Except String Json := do
  let build ← parseBuild j
  let d : Hub.Runtime.Topology.Deployment :=
    { mode := ← parseMode (← field String j "mode")
      database := ← parseDatabase (← field String j "database")
      localFiles := flag j "localFiles" }
  let needsJson := sub j "needs"
  let needs : Needs :=
    { protocol := fieldOr Nat needsJson "protocol" 1
      capabilities := ← (strings needsJson "capabilities").mapM parseCapability
      consoleAsset := fieldOpt Nat needsJson "consoleAsset" }
  let peerJson := sub j "peer"
  let peer : Option Peer ←
    if peerJson.isNull then pure none
    else do
      let capabilities ← (strings peerJson "capabilities").mapM parseCapability
      pure (some
        { protocols := fieldOr (List Nat) peerJson "protocols" []
          capabilities := capabilities
          consoleAsset := fieldOpt Nat peerJson "consoleAsset" })
  let pairing :=
    if d.mode = .hybrid then pairName (Hub.Runtime.Startup.pair needs peer) else "notRequired"
  let row (m : Mechanism) : Json :=
    Json.mkObj
      [("mechanism", mechanismName m),
       ("role", if m.role = .exclusion then "exclusion" else "optimization"),
       ("inPlay", Json.bool (inPlay d m)),
       ("strength", strengthName (build d.database m))]
  return Json.mkObj
    [("admissible", Json.bool (admissible build d)),
     ("shape", stringsJson ((shapeProblems d).map shapeName)),
     ("offenders", stringsJson ((offenders build d).map mechanismName)),
     ("mechanisms", listJson row Mechanism.all),
     ("pairing", pairing)]

end Deployment

/-! ## `mechanism-evidence`

```text
input:  {"manifest": "specified" | "surveyed",
         "overrides": [{"database": DB, "mechanism": MECH, "present": B, "durable": B,
                        "carriesToken": B,
                        "guards": [{"transition": S, "guard": S, "backing": BACKING,
                                    "row": S}, ...]}, ...],
         "mode": MODE, "database": DB, "localFiles": B}
BACKING: "compareAndSwap" | "uniqueKey" | "lockedRow" | "sharedGuardRow" | "stableFact"
         | "observed"
output: {"admissible": B, "shape": [S, ...], "offenders": [MECH, ...],
         "mechanisms": [{"mechanism": MECH, "role": "exclusion" | "optimization",
                         "inPlay": B, "present": B, "durable": B, "carriesToken": B,
                         "guards": N, "unbacked": [S, ...], "strength": STRENGTH}, ...]}
```

The admissibility rule on the classification `Evidence.classify` derives
from a manifest. `manifest` defaults to `specified`. An override replaces
the whole evidence of one mechanism on one database; a field it omits is
false or empty. `unbacked` lists the guards `Hub.Sql.unbacked` finds, by
their text. MODE, DB, MECH, and STRENGTH are as for `deployment`. -/

namespace MechanismEvidence

open Hub.Runtime.Topology
open Hub.Runtime.Evidence
open Deployment (mechanismName strengthName shapeName parseMode parseDatabase parseMechanism)

/-- A backing by name. -/
def parseBacking : String → Except String Hub.Sql.Backing
  | "compareAndSwap" => .ok .compareAndSwap
  | "uniqueKey" => .ok .uniqueKey
  | "lockedRow" => .ok .lockedRow
  | "sharedGuardRow" => .ok .sharedGuardRow
  | "stableFact" => .ok .stableFact
  | "observed" => .ok .observed
  | other => .error s!"unknown backing: {other}"

/-- One declared guard. -/
def parseGuard (j : Json) : Except String Hub.Sql.GuardDecl := do
  return { transition := fieldOr String j "transition" "", guard := ← field String j "guard",
           backing := ← parseBacking (← field String j "backing"),
           row := fieldOr String j "row" "" }

/-- The manifest an input names, with its overrides applied. -/
def parseManifest (j : Json) : Except String Manifest := do
  let base ← match fieldOr String j "manifest" "specified" with
    | "specified" => pure Manifest.specified
    | "surveyed" => pure Manifest.surveyed
    | other => throw s!"unknown manifest: {other}"
  let overrides ← (items j "overrides").mapM fun o => do
    let database ← parseDatabase (← field String o "database")
    let mechanism ← parseMechanism (← field String o "mechanism")
    let guards ← (items o "guards").mapM parseGuard
    let evidence : Evidence :=
      { present := flag o "present", durable := flag o "durable", guards := guards,
        carriesToken := flag o "carriesToken" }
    pure (database, mechanism, evidence)
  return fun database m =>
    match overrides.find? (fun o => o.1 == database && o.2.1 == m) with
    | some o => o.2.2
    | none => base database m

/-- Evaluates the admissibility rule on the derived classification. -/
def run (j : Json) : Except String Json := do
  let manifest ← parseManifest j
  let build := Build.derived manifest
  let d : Hub.Runtime.Topology.Deployment :=
    { mode := ← parseMode (← field String j "mode")
      database := ← parseDatabase (← field String j "database")
      localFiles := flag j "localFiles" }
  let row (m : Mechanism) : Json :=
    let e := manifest d.database m
    Json.mkObj
      [("mechanism", mechanismName m),
       ("role", if m.role = .exclusion then "exclusion" else "optimization"),
       ("inPlay", Json.bool (inPlay d m)),
       ("present", Json.bool e.present), ("durable", Json.bool e.durable),
       ("carriesToken", Json.bool e.carriesToken),
       ("guards", e.guards.length),
       ("unbacked", stringsJson ((Hub.Sql.unbacked e.guards).map (·.guard))),
       ("strength", strengthName (build d.database m))]
  return Json.mkObj
    [("admissible", Json.bool (admissible build d)),
     ("shape", stringsJson ((shapeProblems d).map shapeName)),
     ("offenders", stringsJson ((offenders build d).map mechanismName)),
     ("mechanisms", listJson row Mechanism.all)]

end MechanismEvidence

end Reference.Runtime
